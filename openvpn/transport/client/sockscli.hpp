//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication, and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// SOCKS5 proxy transport object (RFC 1928/1929).  TCP transport only:
// the OpenVPN data channel is carried through the proxy with the CONNECT
// command, mirroring OpenVPN 2's --socks-proxy (proto tcp).

#ifndef OPENVPN_TRANSPORT_CLIENT_SOCKSCLI_H
#define OPENVPN_TRANSPORT_CLIENT_SOCKSCLI_H

#include <cstdint>
#include <memory>
#include <string>

#include <openvpn/io/io.hpp>

#include <openvpn/common/size.hpp>
#include <openvpn/common/exception.hpp>
#include <openvpn/common/number.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/common/userpass.hpp>
#include <openvpn/transport/bindlocal.hpp>
#include <openvpn/transport/tcplink.hpp>
#include <openvpn/transport/client/transbase.hpp>
#include <openvpn/transport/socket_protect.hpp>
#include <openvpn/transport/protocol.hpp>
#include <openvpn/client/remotelist.hpp>

namespace openvpn::SocksProxyTransport {

// RFC 1928 method numbers
enum : unsigned char
{
    METHOD_NOAUTH = 0x00,
    METHOD_USERPASS = 0x02,
    METHOD_UNACCEPTABLE = 0xFF,
};

// RFC 1929 username/password subnegotiation version
constexpr unsigned char USERPASS_VERSION = 0x01;

inline const char *reply_status(const unsigned char rep)
{
    switch (rep)
    {
    case 0x01:
        return "general SOCKS server failure";
    case 0x02:
        return "connection not allowed by ruleset";
    case 0x03:
        return "network unreachable";
    case 0x04:
        return "host unreachable";
    case 0x05:
        return "connection refused";
    case 0x06:
        return "TTL expired";
    case 0x07:
        return "command not supported";
    case 0x08:
        return "address type not supported";
    default:
        return "unknown error";
    }
}

class Options : public RC<thread_safe_refcount>
{
  public:
    using Ptr = RCPtr<Options>;

    RemoteList::Ptr proxy_server;
    std::string username;
    std::string password;

    void set_proxy_server(const std::string &host, const std::string &port)
    {
        proxy_server.reset(new RemoteList(host, port, Protocol(Protocol::TCP), "socks proxy port"));
    }

    void proxy_server_set_enable_cache(const bool enable_cache)
    {
        proxy_server->set_enable_cache(enable_cache);
    }

    static Ptr parse(const OptionList &opt)
    {
        if (opt.exists("socks-proxy"))
        {
            Ptr obj(new Options);
            if (obj->parse_options(opt))
                return obj;
        }
        return Ptr();
    }

  private:
    bool parse_options(const OptionList &opt)
    {
        const Option *sp = opt.get_ptr("socks-proxy");
        if (sp)
        {
            // OpenVPN 2 syntax: socks-proxy server [port] [authfile];
            // the port defaults to 1080, and the authfile holds the
            // username on its first line and the password on its second.
            set_proxy_server(sp->get(1, 256), sp->get_default(2, 16, "1080"));

            const std::string authfile = sp->get_optional(3, 256);
            if (!authfile.empty())
                UserPass::parse_file(authfile,
                                     UserPass::USERNAME_REQUIRED | UserPass::PASSWORD_REQUIRED,
                                     username,
                                     password);
            return true;
        }
        return false;
    }
};

class ClientConfig : public TransportClientFactory
{
  public:
    using Ptr = RCPtr<ClientConfig>;

    RemoteList::Ptr remote_list;
    size_t free_list_max_size;
    Frame::Ptr frame;
    SessionStats::Ptr stats;

    Options::Ptr socks_options;

    SocketProtect *socket_protect;
    BindLocal::Config local_bind;

    static Ptr new_obj()
    {
        return new ClientConfig;
    }

    TransportClient::Ptr new_transport_client_obj(openvpn_io::io_context &io_context,
                                                  TransportClientParent *parent) override;

  private:
    ClientConfig()
        : free_list_max_size(8),
          socket_protect(nullptr)
    {
    }
};

class Client : public TransportClient, AsyncResolvableTCP
{
    using Ptr = RCPtr<Client>;

    using LinkImpl = TCPTransport::TCPLink<openvpn_io::ip::tcp, Client *, false>;

    friend class ClientConfig; // calls constructor
    friend LinkImpl::Base;     // calls tcp_read_handler

    // SOCKS5 handshake progression
    enum SocksState
    {
        Greeting,     // waiting for the method selection reply
        AuthReply,    // waiting for the RFC 1929 username/password reply
        ConnectReply, // waiting for the CONNECT reply
        Established,
    };

  public:
    void transport_start() override
    {
        if (!impl)
        {
            if (!config->socks_options)
            {
                parent->proxy_error(Error::PROXY_ERROR, "socks proxy options not defined");
                return;
            }

            halt = false;

            // Get target server host:port.  We don't care about resolving it
            // since the SOCKS proxy will do that for us.
            remote_list().endpoint_available(&server_host, &server_port, nullptr);

            // Get SOCKS proxy host:port, and resolve it if not already cached
            if (proxy_remote_list().endpoint_available(&proxy_host, &proxy_port, nullptr))
            {
                // already cached
                start_connect_();
            }
            else
            {
                // resolve it
                parent->transport_pre_resolve();

                async_resolve_lock();
                async_resolve_name(proxy_host, proxy_port);
            }
        }
    }

    bool transport_send_const(const Buffer &buf) override
    {
        return send_const(buf);
    }

    bool transport_send(BufferAllocated &buf) override
    {
        return send(buf);
    }

    bool transport_send_queue_empty() override
    {
        if (impl)
            return impl->send_queue_empty();
        return false;
    }

    bool transport_has_send_queue() override
    {
        return true;
    }

    void transport_stop_requeueing() override
    {
    }

    size_t transport_send_queue_size() override
    {
        if (impl)
            return impl->send_queue_size();
        return 0;
    }

    void reset_align_adjust(const size_t align_adjust) override
    {
        if (impl)
            impl->reset_align_adjust(align_adjust);
    }

    void server_endpoint_info(std::string &host, std::string &port, std::string &proto, std::string &ip_addr) const override
    {
        host = server_host;
        port = server_port;
        const IP::Addr addr = server_endpoint_addr();
        proto = "TCP";
        proto += addr.version_string();
        proto += "-via-SOCKS";
        ip_addr = addr.to_string();
    }

    IP::Addr server_endpoint_addr() const override
    {
        return IP::Addr::from_asio(server_endpoint.address());
    }

    Protocol transport_protocol() const override
    {
        if (server_endpoint.address().is_v4())
            return Protocol(Protocol::TCPv4);
        if (server_endpoint.address().is_v6())
            return Protocol(Protocol::TCPv6);
        return Protocol();
    }

    void stop() override
    {
        stop_();
    }
    virtual ~Client()
    {
        stop_();
    }

  private:
    Client(openvpn_io::io_context &io_context_arg,
           ClientConfig *config_arg,
           TransportClientParent *parent_arg)
        : AsyncResolvableTCP(io_context_arg),
          socket(io_context_arg),
          config(config_arg),
          parent(parent_arg),
          halt(false),
          n_transactions(0),
          handshake_state(Greeting)
    {
    }

    void transport_reparent(TransportClientParent *parent_arg) override
    {
        parent = parent_arg;
    }

    bool send_const(const Buffer &cbuf)
    {
        if (impl)
        {
            BufferAllocated buf(cbuf);
            return impl->send(buf);
        }
        return false;
    }

    bool send(BufferAllocated &buf)
    {
        if (impl)
            return impl->send(buf);
        return false;
    }

    void tcp_error_handler(const char *error) // called by LinkImpl and internally
    {
        std::ostringstream os;
        os << "Transport error on '" << server_host << "' via SOCKS proxy " << proxy_host << ':' << proxy_port << " : " << error;
        stop();
        parent->transport_error(Error::TRANSPORT_ERROR, os.str());
    }

    void proxy_error(const Error::Type fatal_err, const std::string &what)
    {
        std::ostringstream os;
        os << "on " << proxy_host << ':' << proxy_port << ": " << what;
        stop();
        parent->proxy_error(fatal_err, os.str());
    }

    bool tcp_read_handler(BufferAllocated &buf) // called by LinkImpl
    {
        if (handshake_state == Established)
            parent->transport_recv(buf);
        else
        {
            try
            {
                handshake_read(buf);
            }
            catch (const std::exception &e)
            {
                proxy_error(Error::PROXY_ERROR, e.what());
            }
        }
        return true;
    }

    void tcp_write_queue_needs_send() // called by LinkImpl
    {
        if (handshake_state == Established)
            parent->transport_needs_send();
    }

    void tcp_eof_handler() // called by LinkImpl
    {
        if (handshake_state == Established)
        {
            config->stats->error(Error::NETWORK_EOF_ERROR);
            tcp_error_handler("NETWORK_EOF_ERROR");
        }
        else
            proxy_error(Error::PROXY_ERROR, "SOCKS proxy closed the connection during the handshake");
    }

    void handshake_read(BufferAllocated &buf)
    {
        // Anti-DoS: the whole handshake is a few dozen bytes.
        if (hs_buf.size() + buf.size() > 4096)
            throw Exception("SOCKS proxy handshake response too large");
        hs_buf.write(buf.c_data(), buf.size());
        process_handshake();
    }

    void process_handshake()
    {
        for (;;)
        {
            switch (handshake_state)
            {
            case Greeting:
                if (hs_buf.size() < 2)
                    return;
                if (hs_buf[0] != 0x05)
                    throw Exception("SOCKS proxy protocol error: bad version in method selection reply");
                switch (hs_buf[1])
                {
                case METHOD_NOAUTH:
                    hs_buf.advance(2);
                    send_connect_request();
                    handshake_state = ConnectReply;
                    break;
                case METHOD_USERPASS:
                    hs_buf.advance(2);
                    send_userpass_request();
                    handshake_state = AuthReply;
                    break;
                default:
                    throw Exception("SOCKS proxy requires an authentication method we don't offer");
                }
                break;

            case AuthReply:
                if (hs_buf.size() < 2)
                    return;
                if (hs_buf[0] != USERPASS_VERSION)
                    throw Exception("SOCKS proxy protocol error: bad version in username/password reply");
                if (hs_buf[1] != 0x00)
                    throw Exception("SOCKS proxy rejected username/password credentials");
                hs_buf.advance(2);
                send_connect_request();
                handshake_state = ConnectReply;
                break;

            case ConnectReply:
                {
                    if (hs_buf.size() < 5)
                        return;
                    const unsigned char rep = hs_buf[1];
                    size_t want;
                    switch (hs_buf[3]) // ATYP
                    {
                    case 0x01: // IPv4
                        want = 4 + 4 + 2;
                        break;
                    case 0x03: // FQDN
                        want = 4 + 1 + size_t(hs_buf[4]) + 2;
                        break;
                    case 0x04: // IPv6
                        want = 4 + 16 + 2;
                        break;
                    default:
                        throw Exception("SOCKS proxy protocol error: bad address type in CONNECT reply");
                    }
                    if (hs_buf.size() < want)
                        return;
                    if (rep != 0x00)
                        throw Exception(std::string("SOCKS proxy CONNECT failed: ") + reply_status(rep));
                    hs_buf.advance(want);
                    handshake_state = Established;
                    socks_established();
                    return;
                }

            case Established:
                return;
            }
        }
    }

    void socks_established()
    {
        OPENVPN_LOG("SOCKS proxy: connection to " << server_host << ':' << server_port << " established via " << proxy_host << ':' << proxy_port);
        // switch socket from SOCKS handshake mode to OpenVPN protocol mode
        if (parent->transport_is_openvpn_protocol())
        {
            impl->set_raw_mode(false);
            parent->transport_connecting();
            if (hs_buf.size())
                impl->inject(hs_buf);
        }
        else
        {
            parent->transport_connecting();
            parent->transport_recv(hs_buf);
        }
        hs_buf.reset_size();
    }

    void send_greeting()
    {
        const bool have_creds = !config->socks_options->username.empty()
                                || !config->socks_options->password.empty();
        BufferAllocated buf;
        config->frame->prepare(Frame::WRITE_HTTP, buf);
        buf.push_back(0x05); // VER
        buf.push_back(have_creds ? 2 : 1); // NMETHODS
        buf.push_back(METHOD_NOAUTH);
        if (have_creds)
            buf.push_back(METHOD_USERPASS);
        send(buf);
    }

    void send_userpass_request()
    {
        const std::string &user = config->socks_options->username;
        const std::string &pass = config->socks_options->password;
        if (user.empty() && pass.empty())
            throw Exception("SOCKS proxy requires username/password credentials");
        if (user.size() > 255 || pass.size() > 255)
            throw Exception("SOCKS proxy username/password too long");

        BufferAllocated buf;
        config->frame->prepare(Frame::WRITE_HTTP, buf);
        buf.push_back(USERPASS_VERSION);
        buf.push_back((unsigned char)user.size());
        buf.write(user.c_str(), user.size());
        buf.push_back((unsigned char)pass.size());
        buf.write(pass.c_str(), pass.size());
        send(buf);
    }

    void send_connect_request()
    {
        const unsigned int port = parse_number_throw<unsigned int>(server_port, "SOCKS proxy target port");
        if (port > 65535)
            throw Exception("SOCKS proxy target port out of range: " + server_port);
        if (server_host.size() > 255)
            throw Exception("SOCKS proxy target hostname too long");

        BufferAllocated buf;
        config->frame->prepare(Frame::WRITE_HTTP, buf);
        buf.push_back(0x05); // VER
        buf.push_back(0x01); // CMD: CONNECT
        buf.push_back(0x00); // RSV
        write_address(buf, server_host, port);
        send(buf);
    }

    // Append ATYP/ADDR/PORT for the CONNECT request, choosing the literal
    // address family when the target is an IP, otherwise handing the
    // hostname to the proxy for resolution (OpenVPN 2 behavior).
    static void write_address(BufferAllocated &buf, const std::string &host, const unsigned int port)
    {
        openvpn_io::error_code ec;
        const openvpn_io::ip::address addr = openvpn_io::ip::make_address(host, ec);
        if (!ec)
        {
            if (addr.is_v4())
            {
                buf.push_back(0x01); // ATYP: IPv4
                const openvpn_io::ip::address_v4::bytes_type b = addr.to_v4().to_bytes();
                buf.write(b.data(), b.size());
            }
            else
            {
                buf.push_back(0x04); // ATYP: IPv6
                const openvpn_io::ip::address_v6::bytes_type b = addr.to_v6().to_bytes();
                buf.write(b.data(), b.size());
            }
        }
        else
        {
            buf.push_back(0x03); // ATYP: FQDN
            buf.push_back((unsigned char)host.size());
            buf.write(host.c_str(), host.size());
        }
        buf.push_back((unsigned char)(port >> 8));
        buf.push_back((unsigned char)port);
    }

    void stop_()
    {
        if (!halt)
        {
            halt = true;
            if (impl)
                impl->stop();

            socket.close();
            async_resolve_cancel();
        }
    }

    // do DNS resolve
    void resolve_callback(const openvpn_io::error_code &error,
                          results_type results) override
    {
        // release resolver allocated resources
        async_resolve_cancel();

        if (!halt)
        {
            if (!error)
            {
                // save resolved endpoint list in proxy remote_list
                proxy_remote_list().set_endpoint_range(results);
                start_connect_();
            }
            else
            {
                std::ostringstream os;
                os << "DNS resolve error on '" << proxy_host << "' for TCP (SOCKS proxy): " << error.message();
                config->stats->error(Error::RESOLVE_ERROR);
                stop();
                parent->transport_error(Error::UNDEF, os.str());
            }
        }
    }

    // do TCP connect
    void start_connect_()
    {
        proxy_remote_list().get_endpoint(server_endpoint);
        OPENVPN_LOG("Contacting " << server_endpoint << " via SOCKS proxy");
        parent->transport_wait_proxy();
        socket.open(server_endpoint.protocol());

        const std::string err = BindLocal::bind(socket, config->local_bind, server_endpoint, true);
        if (!err.empty())
        {
            OPENVPN_LOG("Skipping " << server_endpoint << ": " << err);
            config->stats->error(Error::TRANSPORT_ERROR);
            stop();
            parent->transport_error(Error::UNDEF, err + " (SOCKS Proxy)");
            return;
        }

        if (config->socket_protect)
        {
            if (!config->socket_protect->socket_protect(socket.native_handle(), server_endpoint_addr()))
            {
                config->stats->error(Error::SOCKET_PROTECT_ERROR);
                stop();
                parent->transport_error(Error::UNDEF, "socket_protect error (SOCKS Proxy)");
                return;
            }
        }

        socket.set_option(openvpn_io::ip::tcp::no_delay(true));
        socket.async_connect(server_endpoint, [self = Ptr(this)](const openvpn_io::error_code &error)
                             { OPENVPN_ASYNC_HANDLER;
                               self->start_impl_(error); });
    }

    // start I/O on TCP socket
    void start_impl_(const openvpn_io::error_code &error)
    {
        if (!halt)
        {
            if (!error)
            {
                parent->transport_wait();
                impl.reset(new LinkImpl(this,
                                        socket,
                                        0, // send_queue_max_size is unlimited because we regulate size in cliproto.hpp
                                        config->free_list_max_size,
                                        (*config->frame)[Frame::READ_LINK_TCP],
                                        config->stats));
                impl->set_raw_mode(true);
                impl->start();
                ++n_transactions;

                // negotiate the SOCKS5 method, then CONNECT through to the server
                send_greeting();
            }
            else
            {
                proxy_remote_list().next();

                std::ostringstream os;
                os << "TCP connect error on '" << proxy_host << ':' << proxy_port << "' (" << server_endpoint << ") for TCP-via-SOCKS-proxy session: " << error.message();
                config->stats->error(Error::TCP_CONNECT_ERROR);
                stop();
                parent->transport_error(Error::UNDEF, os.str());
            }
        }
    }

    RemoteList &remote_list() const
    {
        return *config->remote_list;
    }
    RemoteList &proxy_remote_list() const
    {
        return *config->socks_options->proxy_server;
    }

    std::string proxy_host;
    std::string proxy_port;

    std::string server_host;
    std::string server_port;

    openvpn_io::ip::tcp::socket socket;
    ClientConfig::Ptr config;
    TransportClientParent *parent;
    LinkImpl::Ptr impl;
    LinkImpl::protocol::endpoint server_endpoint;
    bool halt;

    unsigned int n_transactions;
    SocksState handshake_state;
    BufferAllocated hs_buf{64, BufAllocFlags::GROW};
};

inline TransportClient::Ptr ClientConfig::new_transport_client_obj(openvpn_io::io_context &io_context, TransportClientParent *parent)
{
    return TransportClient::Ptr(new Client(io_context, this, parent));
}
} // namespace openvpn::SocksProxyTransport

#endif
