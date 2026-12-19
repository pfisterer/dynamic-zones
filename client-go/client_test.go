package dynz_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	dynz "github.com/pfisterer/dynamic-zones/client-go"
)

// bearer returns the request editor the provider uses to authenticate every call with an API token.
func bearer(token string) dynz.ClientOption {
	return dynz.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	})
}

func TestGetZoneDecodesZoneKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/zones/example.dhbw.cloud" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer dynz_token_x" {
			t.Errorf("Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		// The server wraps the zone in zoneData, next to its owners.
		_, _ = w.Write([]byte(`{"zoneData":{"zone":"example.dhbw.cloud","zone_keys":[{"keyname":"k1","algorithm":"hmac-sha256","key":"c2VjcmV0"}]},"owners":["a@dhbw.de"]}`))
	}))
	defer srv.Close()

	c, err := dynz.NewClientWithResponses(srv.URL, bearer("dynz_token_x"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.GetZoneWithResponse(context.Background(), "example.dhbw.cloud")
	if err != nil {
		t.Fatal(err)
	}
	if resp.JSON200 == nil || resp.JSON200.ZoneData == nil || resp.JSON200.ZoneData.ZoneKeys == nil || len(*resp.JSON200.ZoneData.ZoneKeys) != 1 {
		t.Fatalf("zone keys not decoded: %+v", resp.JSON200)
	}
	if resp.JSON200.Owners == nil || len(*resp.JSON200.Owners) != 1 {
		t.Errorf("owners not decoded: %+v", resp.JSON200)
	}
	k := (*resp.JSON200.ZoneData.ZoneKeys)[0]
	if k.Keyname == nil || *k.Keyname != "k1" || k.Algorithm == nil || *k.Algorithm != "hmac-sha256" || k.Key == nil || *k.Key != "c2VjcmV0" {
		t.Errorf("unexpected key %+v", k)
	}
}

func TestCreateDnsRecordSendsTsigFields(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/dns/records/create" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"name":"www","type":"A","value":"192.0.2.1","ttl":60,"zone":"example.dhbw.cloud"}`))
	}))
	defer srv.Close()

	c, err := dynz.NewClientWithResponses(srv.URL, bearer("dynz_token_x"))
	if err != nil {
		t.Fatal(err)
	}
	s := func(v string) *string { return &v }
	ttl := 60
	resp, err := c.CreateDnsRecordWithResponse(context.Background(), dynz.CreateDnsRecordJSONRequestBody{
		Zone: s("example.dhbw.cloud"), Name: s("www"), Type: s("A"), Value: s("192.0.2.1"), Ttl: &ttl,
		KeyName: s("k1"), KeyAlgorithm: s("hmac-sha256"), Key: s("c2VjcmV0"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.JSON201 == nil || resp.JSON201.Value == nil || *resp.JSON201.Value != "192.0.2.1" {
		t.Errorf("record not decoded: %+v", resp.JSON201)
	}
	for k, want := range map[string]string{"key_name": "k1", "key_algorithm": "hmac-sha256", "key": "c2VjcmV0", "zone": "example.dhbw.cloud", "name": "www", "type": "A", "value": "192.0.2.1"} {
		if got[k] != want {
			t.Errorf("body[%s] = %v, want %s", k, got[k], want)
		}
	}
}

func TestDeleteZoneAndListRecords(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/zones/z.dhbw.cloud":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/dns/records" && r.URL.Query().Get("zone") == "z.dhbw.cloud":
			// The zone transfer is authenticated with the zone's TSIG key in three headers.
			if r.Header.Get("X-DNS-Key-Name") != "k1" || r.Header.Get("X-DNS-Key-Algorithm") != "hmac-sha256" || r.Header.Get("X-DNS-Key") != "c2VjcmV0" {
				t.Errorf("TSIG headers missing: %v", r.Header)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"records":[{"name":"a","type":"TXT","value":"\"v\"","ttl":30,"zone":"z.dhbw.cloud"}]}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
	}))
	defer srv.Close()

	c, err := dynz.NewClientWithResponses(srv.URL, bearer("dynz_token_x"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.DeleteZoneWithResponse(context.Background(), "z.dhbw.cloud")
	if err != nil || d.StatusCode() != http.StatusNoContent {
		t.Fatalf("delete: %v %v", err, d)
	}
	l, err := c.ListDnsRecordsWithResponse(context.Background(), &dynz.ListDnsRecordsParams{Zone: "z.dhbw.cloud", XDNSKeyName: "k1", XDNSKeyAlgorithm: "hmac-sha256", XDNSKey: "c2VjcmV0"})
	if err != nil || l.JSON200 == nil || l.JSON200.Records == nil || len(*l.JSON200.Records) != 1 {
		t.Fatalf("list: %v %+v", err, l)
	}
}

func TestCreateZoneDecodesTheSuccessWrapper(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/zones/n.dhbw.cloud" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":{"zone":"n.dhbw.cloud","zone_keys":[{"keyname":"k2","algorithm":"hmac-sha256","key":"a2V5"}]}}`))
	}))
	defer srv.Close()

	c, err := dynz.NewClientWithResponses(srv.URL, bearer("dynz_token_x"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.CreateZoneWithResponse(context.Background(), "n.dhbw.cloud")
	if err != nil {
		t.Fatal(err)
	}
	if resp.JSON201 == nil || resp.JSON201.Success == nil || resp.JSON201.Success.ZoneKeys == nil || len(*resp.JSON201.Success.ZoneKeys) != 1 || *(*resp.JSON201.Success.ZoneKeys)[0].Keyname != "k2" {
		t.Fatalf("created zone not decoded: %+v", resp.JSON201)
	}
}
