package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	socks5Version      = 0x05
	socks5AuthNone     = 0x00
	socks5CmdConnect   = 0x01
	socks5AtypIPv4     = 0x01
	socks5AtypDomain   = 0x03
	socks5AtypIPv6     = 0x04
	socks5RepSuccess   = 0x00
	socks5RepGenFail   = 0x01
	socks5RepCmdUnsupp = 0x07
	socks5RepAtypUnsup = 0x08
)

// SOCKS5Server implementa um servidor SOCKS5 (RFC 1928, comando CONNECT, sem auth)
// roteando conexões TCP pelo RotatingDialer.
type SOCKS5Server struct {
	dialer *RotatingDialer
}

// NewSOCKS5Server cria uma instância do servidor SOCKS5.
func NewSOCKS5Server(dialer *RotatingDialer) *SOCKS5Server {
	return &SOCKS5Server{dialer: dialer}
}

// Serve aceita conexões no listener até que o contexto seja cancelado ou o listener seja fechado.
func (s *SOCKS5Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *SOCKS5Server) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Handshake de métodos: VER | NMETHODS | METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != socks5Version {
		_ = conn.Close()
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		_ = conn.Close()
		return
	}

	// 2. Requisição: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[0] != socks5Version {
		_ = conn.Close()
		return
	}
	if reqHdr[1] != socks5CmdConnect {
		_, _ = conn.Write(socks5Reply(socks5RepCmdUnsupp))
		_ = conn.Close()
		return
	}

	var host string
	switch reqHdr[3] {
	case socks5AtypIPv4:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ip).String()
	case socks5AtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			_ = conn.Close()
			return
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			_ = conn.Close()
			return
		}
		host = string(domain)
	case socks5AtypIPv6:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write(socks5Reply(socks5RepAtypUnsup))
		_ = conn.Close()
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		_ = conn.Close()
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// 3. Conecta no destino pelo RotatingDialer
	upstream, err := s.dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		_, _ = conn.Write(socks5Reply(socks5RepGenFail))
		_ = conn.Close()
		return
	}

	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write(socks5Reply(socks5RepSuccess)); err != nil {
		_ = upstream.Close()
		_ = conn.Close()
		return
	}

	relayBidirectional(conn, upstream)
}

func socks5Reply(rep byte) []byte {
	return []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
}

// ListenAndServeSOCKS5 inicia o servidor SOCKS5 no endereço informado.
func ListenAndServeSOCKS5(ctx context.Context, addr string, dialer *RotatingDialer) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen socks5 %s: %w", addr, err)
	}
	return NewSOCKS5Server(dialer).Serve(ctx, ln)
}
