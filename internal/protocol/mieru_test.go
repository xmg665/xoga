package protocol

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	mclient "github.com/enfein/mieru/v3/apis/client"
	apicommon "github.com/enfein/mieru/v3/apis/common"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

const mieruTestUUID = "4a7b3c1e-1f2d-4e5f-9a8b-7c6d5e4f3a2b"

func newMieruTestClient(t *testing.T, port int, transport pb.TransportProtocol, cred string) mclient.Client {
	t.Helper()
	c := mclient.NewClient()
	if err := c.Store(&mclient.ClientConfig{Profile: &pb.ClientProfile{
		ProfileName: proto.String("t"),
		User:        &pb.User{Name: proto.String(cred), Password: proto.String(cred)},
		Servers: []*pb.ServerEndpoint{{
			IpAddress:    proto.String("127.0.0.1"),
			PortBindings: []*pb.PortBinding{{Port: proto.Int32(int32(port)), Protocol: transport.Enum()}},
		}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { go func() { _ = c.Stop() }() }) // Stop waits ~10s for the mux ticker
	return c
}

func TestMieruTCPAndUDP(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	udpPort, closeUDP := startUDPEchoTag(t, "udp4", "127.0.0.1:0", "")
	defer closeUDP()

	for _, tr := range []struct {
		name  string
		proto pb.TransportProtocol
	}{{"tcp", pb.TransportProtocol_TCP}, {"udp", pb.TransportProtocol_UDP}} {
		t.Run(tr.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.ForceCloseSSL = true
			cfg.MieruTransport = tr.name
			tracker := stats.NewTracker(cfg)
			users, _, _, _ := tracker.ReconcileUsers([]stats.SyncUserSpec{{ID: 3, UUIDOrPass: mieruTestUUID, RemainBytes: -1}})
			network := "tcp"
			if tr.name == "udp" {
				network = "udp"
			}
			port := freeLocalPortNet(t, network)
			spec := &panel.NodeSpec{Protocol: "mieru", ListenIP: "127.0.0.1", ServerPort: port}
			srv, err := NewServer(cfg, spec, tracker, BuildUserIndexForProtocol("mieru", users, 0), acl.NewEngine(false, "", "", "", nil))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			c := newMieruTestClient(t, port, tr.proto, mieruTestUUID)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := c.DialContext(ctx, &net.TCPAddr{IP: net.ParseIP(echoHost), Port: int(echoPort)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			for i := 0; i < 5; i++ {
				msg := []byte("mieru-" + strconv.Itoa(i))
				if _, err := conn.Write(msg); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(msg) {
					t.Fatalf("tcp echo %d: %q %v", i, got, err)
				}
			}

			uconn, err := c.DialContext(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(udpPort)})
			if err != nil {
				t.Fatal(err)
			}
			defer uconn.Close()
			pc := apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(uconn))
			dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(udpPort)}
			if _, err := pc.WriteTo([]byte("udp-ping"), dst); err != nil {
				t.Fatal(err)
			}
			_ = uconn.SetReadDeadline(time.Now().Add(5 * time.Second))
			b := make([]byte, 256)
			n, _, err := pc.ReadFrom(b)
			if err != nil || !containsBytes(b[:n], "udp-ping") {
				t.Fatalf("udp echo: %q %v", b[:n], err)
			}

			// A wrong password is not accepted (the server stays silent).
			bad := newMieruTestClient(t, port, tr.proto, "00000000-0000-0000-0000-000000000000")
			got := make(chan bool, 1)
			go func() {
				bc, err := bad.DialContext(context.Background(), &net.TCPAddr{IP: net.ParseIP(echoHost), Port: int(echoPort)})
				if err != nil {
					got <- false
					return
				}
				defer bc.Close()
				_ = bc.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = bc.Write([]byte("x"))
				n, _ := bc.Read(make([]byte, 1))
				got <- n > 0
			}()
			select {
			case ok := <-got:
				if ok {
					t.Fatal("unknown user must not get through")
				}
			case <-time.After(2500 * time.Millisecond):
			}
			var up int64
			for _, d := range tracker.HarvestTraffic(0) {
				up += d.Upload
			}
			if up == 0 {
				t.Fatal("mieru traffic not accounted")
			}

			// Users added by a panel sync work without restarting the inbound.
			const newUUID = "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"
			users2, _, _, _ := tracker.ReconcileUsers([]stats.SyncUserSpec{{ID: 3, UUIDOrPass: mieruTestUUID, RemainBytes: -1}, {ID: 4, UUIDOrPass: newUUID, RemainBytes: -1}})
			srv.UpdateUsers(BuildUserIndexForProtocol("mieru", users2, 0))
			c2 := newMieruTestClient(t, port, tr.proto, newUUID)
			conn2, err := c2.DialContext(ctx, &net.TCPAddr{IP: net.ParseIP(echoHost), Port: int(echoPort)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn2.Close()
			_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn2.Write([]byte("new-user"))
			got2 := make([]byte, 8)
			if _, err := io.ReadFull(conn2, got2); err != nil || string(got2) != "new-user" {
				t.Fatalf("new user after sync: %q %v", got2, err)
			}
		})
	}
}

func containsBytes(b []byte, s string) bool {
	return len(b) >= len(s) && string(b[len(b)-len(s):]) == s || string(b) == s || (len(b) > len(s) && indexOf(b, s) >= 0)
}

func indexOf(b []byte, s string) int {
	for i := 0; i+len(s) <= len(b); i++ {
		if string(b[i:i+len(s)]) == s {
			return i
		}
	}
	return -1
}

func freeLocalPortNet(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
	return freeTCPPort(t)
}
