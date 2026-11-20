package platform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

// IPLocation looks up the public IP and approximate (city-level) location.
// Primary: ipinfo.io (IP + geo in one call). Fallback: api.ipify.org (IP only).
func IPLocation(ctx context.Context) (*Location, error) {
	if loc, err := ipinfo(ctx); err == nil {
		return loc, nil
	}
	ip, err := ipify(ctx)
	if err != nil {
		return nil, err
	}
	return &Location{Source: "ip", IP: ip}, nil
}

func getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "eam-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &httpError{resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(v)
}

type httpError struct{ code int }

func (e *httpError) Error() string { return "http status " + strconv.Itoa(e.code) }

func ipinfo(ctx context.Context) (*Location, error) {
	var r struct {
		IP, City, Region, Country, Loc, Org string
	}
	if err := getJSON(ctx, "https://ipinfo.io/json", &r); err != nil {
		return nil, err
	}
	loc := &Location{Source: "ip", IP: r.IP, City: r.City, Region: r.Region, Country: r.Country, Org: r.Org}
	if lat, lon, ok := strings.Cut(r.Loc, ","); ok {
		loc.Lat, _ = strconv.ParseFloat(lat, 64)
		loc.Lon, _ = strconv.ParseFloat(lon, 64)
	}
	return loc, nil
}

func ipify(ctx context.Context) (string, error) {
	var r struct{ IP string }
	if err := getJSON(ctx, "https://api.ipify.org?format=json", &r); err != nil {
		return "", err
	}
	return r.IP, nil
}
