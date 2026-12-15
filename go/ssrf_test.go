package aceid

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServerSideSSRFRedirectsAndDNSRebinding(t *testing.T) {
	t.Run("BlocksHTTP302RedirectToMetadataEndpoint", func(t *testing.T) {
		redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam/security-credentials/", http.StatusFound)
		}))
		defer redirectServer.Close()

		_, err := FetchDiscovery(context.Background(), redirectServer.URL, 5*time.Second, RetryPolicy{MaxRetries: 0}, nil)
		if err == nil {
			t.Fatal("expected HTTP 302 redirect to metadata endpoint to be rejected")
		}
	})

	t.Run("BlocksDNSRebindingToPrivateMetadataAndLoopback", func(t *testing.T) {
		if err := validateResolvedIPs("id.example.com", []net.IP{net.ParseIP("93.184.216.34")}); err != nil {
			t.Fatalf("unexpected error for public IP: %v", err)
		}
		if err := validateResolvedIPs("localhost", []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}); err != nil {
			t.Fatalf("unexpected error for loopback host: %v", err)
		}

		badCases := [][]string{
			{"169.254.169.254"},
			{"10.0.0.1"},
			{"172.16.0.1"},
			{"192.168.1.1"},
			{"127.0.0.1"},
			{"::1"},
			{"::ffff:169.254.169.254"},
			{"64:ff9b::169.254.169.254"},
			{"fe80::1"},
			{"93.184.216.34", "169.254.169.254"},
		}
		for _, addrs := range badCases {
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, net.ParseIP(a))
			}
			if err := validateResolvedIPs("rebind.example.com", ips); err == nil {
				t.Errorf("expected DNS rebinding rejection for %v", addrs)
			}
		}
	})

	t.Run("BlocksDiscoveryEndpointSubstitutionToMetadataAndObfuscatedHosts", func(t *testing.T) {
		badEndpoints := []string{
			"https://169.254.169.254/token",
			"https://metadata.google.internal./token",
			"https://0xa9fea9fe/token",
			"https://169.254.43518/token",
			"https://[::ffff:a9fe:a9fe]/token",
			"https://[64:ff9b::a9fe:a9fe]/token",
			"https://169\u3002254\u3002169\u3002254/token",
		}
		for _, ep := range badEndpoints {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issuer := "http://" + r.Host
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer":                 issuer,
					"authorization_endpoint": issuer + "/authorize",
					"token_endpoint":         ep,
					"jwks_uri":               issuer + "/jwks",
				})
			}))
			_, err := FetchDiscovery(context.Background(), srv.URL, 5*time.Second, RetryPolicy{MaxRetries: 0}, nil)
			srv.Close()
			if err == nil {
				t.Errorf("expected discovery endpoint substitution %q to be rejected", ep)
			}
		}
	})
}
