package myucore

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	userRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	hostLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ParsedHandle represents a normalized myu handle.
type ParsedHandle struct {
	Normalized  string
	Kind        string // "domain" | "hosted"
	User        string
	Host        string // host[:port]
	Scheme      string // "https" or "http" (local dev only)
	ManifestURL string
}

// ParseHandle parses and normalizes a domain or user@host handle.
func ParseHandle(raw string, allowLocalHTTP bool) (ParsedHandle, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedHandle{}, errors.New("empty handle")
	}
	if strings.ContainsAny(s, " \t\r\n?#") {
		return ParsedHandle{}, errors.New("handle contains invalid whitespace or URL delimiters")
	}

	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "myu://")
	lower = strings.TrimSuffix(lower, "/")
	if lower == "" || strings.Contains(lower, "/") {
		return ParsedHandle{}, errors.New("handle must not contain path segments")
	}

	var user, hostPart string
	kind := "domain"
	if strings.Contains(lower, "@") {
		parts := strings.Split(lower, "@")
		if len(parts) != 2 {
			return ParsedHandle{}, errors.New("handle must contain at most one '@'")
		}
		user = parts[0]
		hostPart = parts[1]
		kind = "hosted"
		if !userRe.MatchString(user) || strings.Contains(user, "..") {
			return ParsedHandle{}, fmt.Errorf("invalid username %q", user)
		}
	} else {
		hostPart = lower
	}

	if hostPart == "" {
		return ParsedHandle{}, errors.New("empty host")
	}

	hostname, port, err := splitHostPortOptional(hostPart)
	if err != nil {
		return ParsedHandle{}, err
	}

	isLocal := isLocalHost(hostname)
	if isLocal {
		if !allowLocalHTTP {
			return ParsedHandle{}, fmt.Errorf("local host %q not allowed when local HTTP is disabled", hostname)
		}
	} else {
		if !isValidDomain(hostname) {
			return ParsedHandle{}, fmt.Errorf("invalid domain %q", hostname)
		}
	}

	scheme := "https"
	if isLocal && allowLocalHTTP {
		scheme = "http"
	}

	normalizedHost := hostname
	if strings.Contains(hostname, ":") {
		normalizedHost = "[" + hostname + "]"
	}
	if port != "" {
		normalizedHost += ":" + port
	}

	normalized := normalizedHost
	manifestURL := fmt.Sprintf("%s://%s/.well-known/myu.json", scheme, normalizedHost)
	if kind == "hosted" {
		normalized = user + "@" + normalizedHost
		manifestURL = fmt.Sprintf("%s://%s/.well-known/myu/%s.json", scheme, normalizedHost, user)
	}

	return ParsedHandle{
		Normalized:  normalized,
		Kind:        kind,
		User:        user,
		Host:        normalizedHost,
		Scheme:      scheme,
		ManifestURL: manifestURL,
	}, nil
}

func splitHostPortOptional(hostPart string) (hostname, port string, err error) {
	if strings.HasPrefix(hostPart, "[") {
		if strings.HasSuffix(hostPart, "]") {
			return strings.TrimSuffix(strings.TrimPrefix(hostPart, "["), "]"), "", nil
		}
		h, p, err := net.SplitHostPort(hostPart)
		if err != nil {
			return "", "", fmt.Errorf("invalid IPv6 host:port %q: %w", hostPart, err)
		}
		if err := validatePort(p); err != nil {
			return "", "", err
		}
		return h, p, nil
	}
	if strings.Contains(hostPart, ":") {
		h, p, err := net.SplitHostPort(hostPart)
		if err != nil {
			return "", "", fmt.Errorf("invalid host:port %q: %w", hostPart, err)
		}
		if err := validatePort(p); err != nil {
			return "", "", err
		}
		return h, p, nil
	}
	return hostPart, "", nil
}

func validatePort(p string) error {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", p)
	}
	return nil
}

func isLocalHost(hostname string) bool {
	if hostname == "localhost" {
		return true
	}
	if ip := net.ParseIP(hostname); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isValidDomain(hostname string) bool {
	if len(hostname) == 0 || len(hostname) > 253 {
		return false
	}
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if !hostLabelRe.MatchString(lbl) {
			return false
		}
	}
	return true
}
