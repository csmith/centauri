package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"chameth.com/centauri/v2/internal/proxy"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
)

// Parse reads a configuration file from the given reader, and returns the routes that it contains. Routes may only
// use the certificate providers with the given names.
func Parse(reader io.Reader, providers []string) (routes []*proxy.Route, fallback *proxy.Route, err error) {
	p := &parser{providers: providers}
	scanner := bufio.NewScanner(reader)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := p.parseLine(lineNumber, line); err != nil {
			return nil, nil, err
		}
	}

	if err := p.finishRoute(); err != nil {
		return nil, nil, err
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	return p.routes, p.fallback, nil
}

type parser struct {
	providers []string
	routes    []*proxy.Route
	fallback  *proxy.Route
	route     *proxy.Route
	routeLine int
}

var routeDirectives = map[string]func(p *parser, args string) error{
	"upstream":            (*parser).parseUpstream,
	"header":              func(p *parser, args string) error { return parseHeader(args, p.route) },
	"on_error":            func(p *parser, args string) error { return parseOnError(args, p.route) },
	"provider":            (*parser).parseProvider,
	"fallback":            (*parser).parseFallback,
	"redirect-to-primary": (*parser).parseRedirectToPrimary,
	"subject":             (*parser).parseSubject,
}

func (p *parser) parseLine(lineNumber int, line string) error {
	directive, args, _ := strings.Cut(line, " ")
	directive = strings.ToLower(directive)
	if directive == "route" {
		return p.startRoute(lineNumber, args)
	}

	parse, ok := routeDirectives[directive]
	if !ok {
		return fmt.Errorf("line %d: invalid line: %s", lineNumber, line)
	}
	if p.route == nil {
		return fmt.Errorf("line %d: %s without route: %s", lineNumber, directive, line)
	}
	if err := parse(p, args); err != nil {
		return fmt.Errorf("line %d: %w", lineNumber, err)
	}
	return nil
}

func (p *parser) startRoute(lineNumber int, args string) error {
	domains, err := parseRouteDomains(args)
	if err != nil {
		return fmt.Errorf("line %d: %w", lineNumber, err)
	}
	if err := p.finishRoute(); err != nil {
		return err
	}
	p.route = &proxy.Route{
		Domains:   domains,
		Upstreams: []proxy.Upstream{},
	}
	p.routeLine = lineNumber
	return nil
}

func (p *parser) finishRoute() error {
	if p.route == nil {
		return nil
	}
	if len(p.route.Upstreams) == 0 {
		return fmt.Errorf("line %d: no upstreams specified for route %s", p.routeLine, p.route.Domains)
	}
	p.routes = append(p.routes, p.route)
	return nil
}

func (p *parser) parseUpstream(args string) error {
	host, err := parseUpstreamAddress(args)
	if err != nil {
		return err
	}
	p.route.Upstreams = append(p.route.Upstreams, proxy.Upstream{Host: host})
	return nil
}

func (p *parser) parseProvider(args string) error {
	if len(p.route.Providers) > 0 {
		return fmt.Errorf("route %s has multiple providers", p.route.Domains)
	}
	providers, err := ParseProviders(args, p.providers)
	if err != nil {
		return err
	}
	p.route.Providers = providers
	return nil
}

func (p *parser) parseFallback(string) error {
	if p.fallback != nil {
		return fmt.Errorf("multiple fallback routes specified: %s and %s", p.route.Domains, p.fallback.Domains)
	}
	p.fallback = p.route
	return nil
}

func (p *parser) parseRedirectToPrimary(string) error {
	if p.route.RedirectToPrimary {
		return fmt.Errorf("multiple redirect-to-primary options specified in route %s", p.route.Domains)
	}
	if len(p.route.Domains) < 2 {
		return fmt.Errorf("redirect-to-primary specified with only a single domain in route %s", p.route.Domains)
	}
	p.route.RedirectToPrimary = true
	return nil
}

func (p *parser) parseSubject(args string) error {
	if args == "" {
		return fmt.Errorf("no domains specified for subject in route %s", p.route.Domains)
	}
	p.route.Subject = append(p.route.Subject, strings.Fields(args)...)
	return nil
}

// ParseProviders parses the names of one or more certificate providers that are to be used together, joined with "+".
// Each must be one of the defined ones.
func ParseProviders(input string, defined []string) ([]string, error) {
	var res []string
	for name := range strings.SplitSeq(input, "+") {
		name = strings.TrimSpace(name)
		if !slices.Contains(defined, name) {
			return nil, fmt.Errorf("unknown certificate provider: %q", name)
		}
		if slices.Contains(res, name) {
			return nil, fmt.Errorf("certificate provider used more than once: %q", name)
		}
		res = append(res, name)
	}
	return res, nil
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
