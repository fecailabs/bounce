package scan

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/bounce/internal/detect"
	"github.com/fecailabs/bounce/internal/httpx"
	"github.com/fecailabs/bounce/internal/payload"
)

var errNoParam = errors.New("parameter not present")

type Finding struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Param      string `json:"param"`
	Where      string `json:"where"`
	Vector     string `json:"vector"`
	Kind       string `json:"kind"`
	Status     int    `json:"status"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Method      string
	Body        string
	Only        map[string]bool
	Canary      string
	FuzzNames   bool
	Follow      bool
	Concurrency int
	Delay       time.Duration
}

type job struct {
	target string
	param  string
	where  string
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	var jobs []job
	for _, target := range targets {
		present := map[string]bool{}
		for _, param := range queryParams(target) {
			present[param] = true
			if allowed(options.Only, param) {
				jobs = append(jobs, job{target, param, "query"})
			}
		}
		if options.Body != "" {
			for _, param := range bodyParams(options.Body) {
				if allowed(options.Only, param) {
					jobs = append(jobs, job{target, param, "body"})
				}
			}
		}
		if options.FuzzNames {
			for _, name := range payload.ParamNames() {
				if !present[name] && allowed(options.Only, name) {
					jobs = append(jobs, job{target, name, "name"})
				}
			}
		}
	}

	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, current := range jobs {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(item job) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if options.Delay > 0 {
				time.Sleep(options.Delay)
			}
			if finding, ok := test(client, options, item); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(current)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool {
		if findings[a].URL != findings[b].URL {
			return findings[a].URL < findings[b].URL
		}
		return findings[a].Param < findings[b].Param
	})
	return findings
}

func test(client *httpx.Client, options Options, item job) (Finding, bool) {
	for _, vector := range payload.Vectors(options.Canary) {
		response, err := send(client, options, item, vector)
		if err != nil {
			continue
		}
		if detect.LocationMatch(response.Header.Get("Location"), options.Canary) {
			return finding(options, item, vector, "header", "high", response.Status), true
		}
		if detect.LocationMatch(detect.RefreshTarget(response.Header.Get("Refresh")), options.Canary) {
			return finding(options, item, vector, "refresh-header", "high", response.Status), true
		}
		if options.Follow {
			if hop, ok := followOnce(client, item.target, response); ok {
				if detect.LocationMatch(hop.Header.Get("Location"), options.Canary) {
					return finding(options, item, vector, "second-hop", "high", hop.Status), true
				}
				if detect.BodyRedirect(hop.Body, options.Canary) {
					return finding(options, item, vector, "second-hop-client-side", "medium", hop.Status), true
				}
			}
		}
	}
	for _, vector := range payload.SchemeVectors(options.Canary) {
		response, err := send(client, options, item, vector)
		if err != nil {
			continue
		}
		if scheme := detect.SchemeMatch(response.Header.Get("Location"), options.Canary); scheme != "" {
			return finding(options, item, vector, scheme+"-scheme", "high", response.Status), true
		}
	}
	for _, vector := range payload.Markup(options.Canary) {
		response, err := send(client, options, item, vector)
		if err != nil {
			continue
		}
		if detect.BodyRedirect(response.Body, options.Canary) {
			return finding(options, item, vector, "client-side", "medium", response.Status), true
		}
	}
	return Finding{}, false
}

func followOnce(client *httpx.Client, base string, response *httpx.Response) (*httpx.Response, bool) {
	if response.Status < 300 || response.Status >= 400 {
		return nil, false
	}
	location := response.Header.Get("Location")
	if location == "" {
		return nil, false
	}
	origin, err := url.Parse(base)
	if err != nil {
		return nil, false
	}
	next, err := origin.Parse(location)
	if err != nil || !strings.EqualFold(next.Host, origin.Host) {
		return nil, false
	}
	hop, err := client.Send("GET", next.String(), "")
	if err != nil {
		return nil, false
	}
	return hop, true
}

func finding(options Options, item job, vector, kind, confidence string, status int) Finding {
	return Finding{
		URL: item.target, Method: options.Method, Param: item.param, Where: item.where,
		Vector: vector, Kind: kind, Status: status, Confidence: confidence,
	}
}

func send(client *httpx.Client, options Options, item job, value string) (*httpx.Response, error) {
	if item.where == "body" {
		body, ok := injectBody(options.Body, item.param, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.target, body)
	}
	if item.where == "name" {
		target, ok := addQuery(item.target, item.param, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send(options.Method, target, options.Body)
	}
	target, ok := injectQuery(item.target, item.param, value)
	if !ok {
		return nil, errNoParam
	}
	return client.Send(options.Method, target, options.Body)
}

func queryParams(target string) []string {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil
	}
	var out []string
	for key := range parsed.Query() {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func bodyParams(body string) []string {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil
	}
	var out []string
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func injectQuery(raw, param, value string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	query := parsed.Query()
	if _, ok := query[param]; !ok {
		return "", false
	}
	query.Set(param, value)
	parsed.RawQuery = query.Encode()
	return parsed.String(), true
}

func addQuery(raw, param, value string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	query := parsed.Query()
	query.Set(param, value)
	parsed.RawQuery = query.Encode()
	return parsed.String(), true
}

func injectBody(body, param, value string) (string, bool) {
	values, err := url.ParseQuery(body)
	if err != nil {
		return "", false
	}
	if _, ok := values[param]; !ok {
		return "", false
	}
	values.Set(param, value)
	return values.Encode(), true
}

func allowed(only map[string]bool, param string) bool {
	if len(only) == 0 {
		return true
	}
	return only[param]
}
