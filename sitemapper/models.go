package sitemapper

import "time"

// Page represents a single crawled page with rich metadata.
type Page struct {
	URL          string            `json:"url"`
	StatusCode   int               `json:"status_code"`
	ContentType  string            `json:"content_type"`
	Title        string            `json:"title"`
	Depth        int               `json:"depth"`
	Links        []string          `json:"links"`
	JSFiles      []string          `json:"js_files"`
	Headers      map[string]string `json:"headers"`
	Tech         []string          `json:"tech"`
	DiscoveredAt time.Time         `json:"discovered_at"`
}

// FormInput represents a single HTML form field.
type FormInput struct {
	Name     string `json:"name"`
	Type     string `json:"type"`     // "text", "password", "hidden", "file", "email", "select", "textarea", etc.
	Required bool   `json:"required"`
	// Value is what the field holds when the page loads. It is not saved with
	// the site map: hidden fields carry CSRF tokens.
	Value string `json:"-"`

	Checked  bool `json:"-"` // a radio button or checkbox that is on
	Disabled bool `json:"-"` // a browser does not send it

	// Selected is what a <select> sends when left alone. Value is its first
	// choice that is not empty when that is nothing ("-- please choose --").
	Selected []string `json:"-"`
}

// Form represents a discovered HTML <form> element.
type Form struct {
	PageURL string      `json:"page_url"`
	Action  string      `json:"action"`
	Method  string      `json:"method"` // "GET" or "POST"
	Enctype string      `json:"enctype,omitempty"`
	Inputs  []FormInput `json:"inputs"`

	// Submits are the form's submit buttons, those without a name included.
	Submits []FormSubmit `json:"-"`
}

// FormSubmit is one submit button of a form.
type FormSubmit struct {
	Name, Value string
	Label       string // the text on it
	Action      string // its own address (formaction), "" for the form's
}

// Endpoint represents a discovered HTTP endpoint with its parameters.
type Endpoint struct {
	URL    string   `json:"url"`
	Method string   `json:"method"` // "GET", "POST", "PUT", "DELETE", etc.
	Params []string `json:"params"`
	Source string   `json:"source"` // "html_link"|"html_form"|"js_extract"|"robots"|"sitemap_xml"|"analyzer"

	// NotOpened names the button or link that leads here when the crawler did
	// not let it through, because it may delete, pay or log out; HeldClick
	// stands for the request of an ordinary button that may store something.
	NotOpened string `json:"not_opened,omitempty"`

	// Body is the JSON the page itself sent there (dom_xhr only). It can hold
	// what a user typed, so it is not saved with the site map.
	Body string `json:"-"`
}

// JSFile represents a discovered JavaScript file and the paths extracted from it.
type JSFile struct {
	URL   string   `json:"url"`
	Paths []string `json:"paths"`
}

// MapStats holds aggregate statistics about the site map.
type MapStats struct {
	TotalPages     int            `json:"total_pages"`
	TotalForms     int            `json:"total_forms"`
	TotalEndpoints int            `json:"total_endpoints"`
	TotalJSFiles   int            `json:"total_js_files"`
	MaxDepth       int            `json:"max_depth"`
	Technologies   map[string]int `json:"technologies"`
}

// SiteMap is the complete discovered structure of a target host.
// It is the central data structure that feeds all DORM plugins and the DAST analyzer.
type SiteMap struct {
	Host           string     `json:"host"`
	BaseURL        string     `json:"base_url"`
	ScanID         string     `json:"scan_id"`
	Pages          []Page     `json:"pages"`
	Endpoints      []Endpoint `json:"endpoints"`
	Forms          []Form     `json:"forms"`
	JSFiles        []JSFile   `json:"js_files"`
	RobotDisallows []string   `json:"robot_disallows"` // paths from robots.txt Disallow directives
	SitemapURLs    []string   `json:"sitemap_urls"`    // URLs found in sitemap.xml
	Stats          MapStats   `json:"stats"`
	CreatedAt      time.Time  `json:"created_at"`
}
