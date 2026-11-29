package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"chameth.com/centauri/v2/internal/proxy"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
)

// Parse reads a configuration file from the given reader, and returns the routes that it contains.
func Parse(reader io.Reader) (routes []*proxy.Route, fallback *proxy.Route, err error) {
	var route *proxy.Route
	var lineNumber, routeLine int

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		directive, args, _ := strings.Cut(line, " ")

		var lineErr error
		switch strings.ToLower(directive) {
		case "route":
			domains, err := parseRouteDomains(args)
			if err != nil {
				lineErr = err
				break
			}
			if route != nil {
				if len(route.Upstreams) == 0 {
					return nil, nil, fmt.Errorf(
						"line %d: no upstreams specified for route %s",
						routeLine,
						route.Domains,
					)
				}
				routes = append(routes, route)
			}
			route = &proxy.Route{
				Domains:   domains,
				Upstreams: []proxy.Upstream{},
			}
			routeLine = lineNumber
		case "upstream":
			if route == nil {
				lineErr = fmt.Errorf("upstream without route: %s", line)
				break
			}
			host, err := parseUpstreamAddress(args)
			if err != nil {
				lineErr = err
				break
			}
			route.Upstreams = append(route.Upstreams, proxy.Upstream{Host: host})
		case "header":
			if route == nil {
				lineErr = fmt.Errorf("header without route: %s", line)
				break
			}
			lineErr = parseHeader(args, route)
		case "on_error":
			if route == nil {
				lineErr = fmt.Errorf("on_error without route: %s", line)
				break
			}
			lineErr = parseOnError(args, route)
		case "provider":
			if route == nil {
				lineErr = fmt.Errorf("provider without route: %s", line)
				break
			}
			if route.Provider != "" {
				lineErr = fmt.Errorf("route %s has multiple providers", route.Domains)
				break
			}
			route.Provider = args
		case "fallback":
			if route == nil {
				lineErr = fmt.Errorf("fallback without route: %s", line)
				break
			}
			if fallback != nil {
				lineErr = fmt.Errorf("multiple fallback routes specified: %s and %s", route.Domains, fallback.Domains)
				break
			}
			fallback = route
		case "redirect-to-primary":
			if route == nil {
				lineErr = fmt.Errorf("redirect-to-primary without route: %s", line)
				break
			}
			if route.RedirectToPrimary {
				lineErr = fmt.Errorf("multiple redirect-to-primary options specified in route %s", route.Domains)
				break
			}
			if len(route.Domains) < 2 {
				lineErr = fmt.Errorf(
					"redirect-to-primary specified with only a single domain in route %s",
					route.Domains,
				)
				break
			}
			route.RedirectToPrimary = true
		case "subject":
			if route == nil {
				lineErr = fmt.Errorf("subject without route: %s", line)
				break
			}
			if args == "" {
				lineErr = fmt.Errorf("no domains specified for subject in route %s", route.Domains)
				break
			}
			route.Subject = append(route.Subject, strings.Fields(args)...)
		default:
			if len(line) > 0 {
				lineErr = fmt.Errorf("invalid line: %s", line)
			}
		}

		if lineErr != nil {
			return nil, nil, fmt.Errorf("line %d: %w", lineNumber, lineErr)
		}
	}

	if route != nil {
		if len(route.Upstreams) == 0 {
			return nil, nil, fmt.Errorf("line %d: no upstreams specified for route %s", routeLine, route.Domains)
		}
		routes = append(routes, route)
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	return
}

func parseRouteDomains(args string) ([]string, error) {
	domains := strings.Fields(strings.ToLower(args))
	if len(domains) == 0 {
		return nil, errors.New("no domains specified for route")
	}
	for i, domain := range domains {
		if !proxy.IsDomainName(domain) {
			return nil, fmt.Errorf("invalid domain name in route: %q", domain)
		}
		domains[i] = strings.TrimSuffix(domain, ".")
	}
	return domains, nil
}

func parseOnError(args string, route *proxy.Route) error {
	parts := strings.Fields(args)
	if len(parts) != 2 {
		return fmt.Errorf("invalid on_error line: %s", args)
	}

	status, err := strconv.Atoi(parts[0])
	if err != nil || status < 400 || status > 599 {
		return fmt.Errorf("invalid status code for on_error: %s (must be 400-599)", parts[0])
	}

	host, path, found := strings.Cut(parts[1], "/")
	if host == "" {
		return fmt.Errorf("no upstream specified for on_error: %s", args)
	}
	if strings.ContainsAny(host, "?#") {
		return fmt.Errorf("on_error path must begin with a /: %s", parts[1])
	}
	host, err = parseUpstreamAddress(host)
	if err != nil {
		return err
	}

	mapping := proxy.ErrorMapping{
		Status:   status,
		Upstream: host,
	}

	if found && path != "" {
		target, err := url.Parse("/" + path)
		if err != nil || target.RawQuery == "" && strings.Contains(path, "?") {
			return fmt.Errorf("invalid path for on_error: %s", parts[1])
		}
		mapping.Path = target.Path
		mapping.RawQuery = target.RawQuery
	}

	route.ErrorMappings = append(route.ErrorMappings, mapping)
	return nil
}

// parseUpstreamAddress validates a host[:port] upstream address and returns it in the canonical
// form the proxy dials: lowercase ASCII (non-ASCII names are converted to punycode), no trailing
// dot, IP addresses in their standard form, and an explicit port (defaulting to 80).
func parseUpstreamAddress(addr string) (string, error) {
	if addr == "" {
		return "", errors.New("no upstream address specified")
	}
	if strings.Contains(addr, "://") {
		return "", fmt.Errorf("invalid upstream address %q: must not include a scheme", addr)
	}

	host, port := addr, "80"
	bracketed := strings.HasPrefix(addr, "[")
	if bracketed && strings.HasSuffix(addr, "]") {
		host = addr[1 : len(addr)-1]
	} else if strings.Contains(addr, ":") {
		var err error
		if host, port, err = net.SplitHostPort(addr); err != nil {
			return "", fmt.Errorf("invalid upstream address %q: must be host or host:port", addr)
		}
	}

	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", fmt.Errorf("invalid port in upstream address %q: must be 1-65535", addr)
	}
	port = strconv.FormatUint(portNumber, 10)

	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() == bracketed {
		return net.JoinHostPort(ip.String(), port), nil
	} else if bracketed {
		return "", fmt.Errorf("invalid upstream address %q: only IPv6 addresses may be in brackets", addr)
	}

	host, err = normaliseHostname(host)
	if err != nil {
		return "", fmt.Errorf("invalid host in upstream address %q: %w", addr, err)
	}
	return net.JoinHostPort(host, port), nil
}

func normaliseHostname(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	for _, r := range host {
		if r > unicode.MaxASCII {
			ascii, err := idna.Lookup.ToASCII(host)
			if err != nil {
				return "", err
			}
			host = ascii
			break
		}
	}
	host = strings.ToLower(host)

	if host == "" || len(host) > 253 {
		return "", errors.New("must be 1-253 characters")
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return "", errors.New("each label must be 1-63 characters")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return "", fmt.Errorf("invalid character %q", r)
			}
		}
	}
	return host, nil
}

func parseHeader(args string, route *proxy.Route) error {
	operation, rest := cutField(args)
	name, value := cutField(rest)

	var op proxy.HeaderOp
	needsValue := true
	switch strings.ToLower(operation) {
	case "delete":
		op = proxy.HeaderOpDelete
		needsValue = false
	case "add":
		op = proxy.HeaderOpAdd
	case "replace":
		op = proxy.HeaderOpReplace
	case "default":
		op = proxy.HeaderOpDefault
	default:
		return fmt.Errorf("invalid header operation: %s", operation)
	}

	if name == "" || needsValue == (value == "") {
		return fmt.Errorf("invalid header %s line: %s", strings.ToLower(operation), args)
	}
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("invalid header name: %q", name)
	}

	route.Headers = append(
		route.Headers,
		proxy.Header{
			Operation: op,
			Name:      name,
			Value:     value,
		},
	)
	return nil
}

// cutField splits s at the first run of whitespace, returning the first field and the rest of s
// with surrounding whitespace removed.
func cutField(s string) (field, rest string) {
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, unicode.IsSpace)
	if i == -1 {
		return s, ""
	}
	return s[:i], strings.TrimSpace(s[i:])
}
