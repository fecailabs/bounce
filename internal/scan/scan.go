package scan

import (
	"errors"
	"net/url"
	"sort"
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
	Confidence string `json:"confidence"`
}

type Options struct {
	Method      string
	Body        string
	Only        map[string]bool
	Canary      string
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
		for _, param := range queryParams(target) {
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
			return Finding{
				URL: item.target, Method: options.Method, Param: item.param, Where: item.where,
				Vector: vector, Kind: "header", Confidence: "high",
			}, true
		}
	}
	for _, vector := range payload.Markup(options.Canary) {
		response, err := send(client, options, item, vector)
		if err != nil {
			continue
		}
		if detect.BodyRedirect(response.Body, options.Canary) {
			return Finding{
				URL: item.target, Method: options.Method, Param: item.param, Where: item.where,
				Vector: vector, Kind: "client-side", Confidence: "medium",
			}, true
		}
	}
	return Finding{}, false
}

func send(client *httpx.Client, options Options, item job, value string) (*httpx.Response, error) {
	if item.where == "body" {
		body, ok := injectBody(options.Body, item.param, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.target, body)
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
