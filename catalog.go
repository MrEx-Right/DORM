package main

import (
	"DORM/models"
	"DORM/nuclei"
	"DORM/plugins"
	"DORM/plugins/bflaengine"
	"DORM/plugins/blindrceengine"
	"DORM/plugins/idorengine"
	"DORM/plugins/jwtengine"
	"DORM/plugins/nosqliengine"
	"DORM/plugins/promptinjectionengine"
	"DORM/plugins/sqliengine"
	"DORM/plugins/ssrfengine"
	"DORM/plugins/sstiengine"
	"DORM/plugins/subreaper"
	"DORM/plugins/wafengine"
	"DORM/plugins/xssengine"
	"slices"
	"strings"
)

// ==========================================
// PLUGIN CATALOG
// ==========================================
//
// The one list of scanner plugins. The scan engine queues them in this order
// and the Plugins page groups them by Category. Before v2.0.0 the
// engine list (handleScan) and the Plugins page labels (a hand-kept map in
// plugins/helpers.go) were separate: 30 labels matched no plugin's Name(),
// so unticking nothing still skipped those 30 plugins.

const (
	catRecon     = "Recon & Info Gathering"
	catInjection = "Injection Vulnerabilities"
	catMisconfig = "Misconfiguration & Exposure"
	catCloud     = "Cloud & Infrastructure"
	catAI        = "AI & LLM Infrastructure"
	catAuth      = "Authentication & Sessions"
	catLogic     = "Advanced Logic"
	catVuln      = "Vulnerability Checks"
	catFramework = "Framework Misconfiguration"
)

// categoryOrder is the Plugins page's section order.
var categoryOrder = []string{catRecon, catInjection, catMisconfig, catCloud, catAI, catAuth, catLogic, catVuln, catFramework}

type pd = models.PluginDescriptor

func plugin(id, cat string, newFn func() models.ScannerPlugin) pd {
	return pd{ID: id, Category: cat, New: newFn}
}

var pluginCatalog = buildCatalog([]pd{
	// ── Engine-powered plugins (prioritized) ──
	plugin("waf", catRecon, func() models.ScannerPlugin { return &wafengine.WAFDetectorPlugin{} }),
	{ID: "xss", Category: catInjection,
		New: func() models.ScannerPlugin { return &xssengine.XSSPlugin{} }},
	{ID: "stored-xss", Category: catInjection, Writes: true,
		New: func() models.ScannerPlugin { return &xssengine.StoredXSSPlugin{} }},
	{ID: "sqli", Category: catInjection,
		New: func() models.ScannerPlugin { return &sqliengine.SQLInjectionPlugin{} }},
	plugin("nosqli", catInjection, func() models.ScannerPlugin { return &nosqliengine.NoSQLPlugin{} }),
	plugin("idor", catAuth, func() models.ScannerPlugin { return &idorengine.IDORPlugin{} }),

	plugin("fingerprint", catRecon, func() models.ScannerPlugin { return &plugins.FingerprintPlugin{} }),
	plugin("tls-protocols", catVuln, func() models.ScannerPlugin { return &plugins.TLSCheckPlugin{} }),
	plugin("bruteforce", catAuth, func() models.ScannerPlugin { return &plugins.BruteForcePlugin{} }),
	plugin("spider", catRecon, func() models.ScannerPlugin { return &SpiderPlugin{} }),
	plugin("exploit-db", catVuln, func() models.ScannerPlugin { return &plugins.EDBPlugin{} }),
	plugin("open-ports", catRecon, func() models.ScannerPlugin { return &plugins.PortCheckPlugin{} }),
	plugin("unnecessary-ports", catRecon, func() models.ScannerPlugin { return &plugins.UnnecessaryPortsPlugin{} }),
	{ID: "dom-xss", Category: catInjection,
		New: func() models.ScannerPlugin { return &plugins.DOMScannerPlugin{} }},
	{ID: "passive-cve", Category: catVuln, OptIn: true,
		New: func() models.ScannerPlugin { return &plugins.PassiveCVEPlugin{} }},
	// One engine job per loaded nuclei-templates template (nuclei/).
	{ID: "nuclei-templates", Category: catVuln, Pool: true,
		New: func() models.ScannerPlugin { return nuclei.PoolPlugin{} }},

	// ── Active core scanners ──
	plugin("banner-grab", catRecon, func() models.ScannerPlugin { return &plugins.BannerGrabPlugin{} }),
	plugin("security-headers", catMisconfig, func() models.ScannerPlugin { return &plugins.HTTPHeaderPlugin{} }),
	plugin("ssl-certificate", catMisconfig, func() models.ScannerPlugin { return &plugins.SSLCheckPlugin{} }),
	plugin("dirbuster", catRecon, func() models.ScannerPlugin { return &plugins.DirBusterPlugin{} }),
	plugin("cors", catMisconfig, func() models.ScannerPlugin { return &plugins.CORSCheckPlugin{} }),
	plugin("wp-user-disclosure", catAuth, func() models.ScannerPlugin { return &plugins.WPUserEnumPlugin{} }),
	plugin("phpinfo", catRecon, func() models.ScannerPlugin { return &plugins.PHPInfoPlugin{} }),
	plugin("open-redirect", catAuth, func() models.ScannerPlugin { return &plugins.OpenRedirectPlugin{} }),

	plugin("lfi", catInjection, func() models.ScannerPlugin { return &plugins.LFIPlugin{} }),
	plugin("spring-boot", catMisconfig, func() models.ScannerPlugin { return &plugins.SpringBootPlugin{} }),
	plugin("git-config", catMisconfig, func() models.ScannerPlugin { return &plugins.GitConfigPlugin{} }),
	plugin("backup-file", catMisconfig, func() models.ScannerPlugin { return &plugins.BackupFilePlugin{} }),
	plugin("apache-status", catMisconfig, func() models.ScannerPlugin { return &plugins.ApacheStatusPlugin{} }),
	plugin("ds-store", catMisconfig, func() models.ScannerPlugin { return &plugins.DSStorePlugin{} }),
	plugin("trace-method", catMisconfig, func() models.ScannerPlugin { return &plugins.TraceMethodPlugin{} }),
	plugin("env-file", catMisconfig, func() models.ScannerPlugin { return &plugins.EnvFilePlugin{} }),

	plugin("cms", catRecon, func() models.ScannerPlugin { return &plugins.CMSTestPlugin{} }),
	plugin("admin-panel", catAuth, func() models.ScannerPlugin { return &plugins.AdminPanelPlugin{} }),
	plugin("laravel-debug", catMisconfig, func() models.ScannerPlugin { return &plugins.LaravelDebugPlugin{} }),
	plugin("docker-api", catMisconfig, func() models.ScannerPlugin { return &plugins.DockerAPIPlugin{} }),
	plugin("cookie-security", catAuth, func() models.ScannerPlugin { return &plugins.CookieSecPlugin{} }),
	plugin("security-txt", catRecon, func() models.ScannerPlugin { return &plugins.SecurityTxtPlugin{} }),
	plugin("webdav", catMisconfig, func() models.ScannerPlugin { return &plugins.WebDAVPlugin{} }),
	plugin("email-disclosure", catRecon, func() models.ScannerPlugin { return &plugins.EmailExtractPlugin{} }),
	plugin("s3-bucket", catCloud, func() models.ScannerPlugin { return &plugins.S3BucketPlugin{} }),
	plugin("baas", catCloud, func() models.ScannerPlugin { return &plugins.BaaSPlugin{} }),
	plugin("cloud-storage", catCloud, func() models.ScannerPlugin { return &plugins.CloudStoragePlugin{} }),
	plugin("ai-vectordb", catAI, func() models.ScannerPlugin { return &plugins.AIVectorDBPlugin{} }),
	plugin("slopsquatting", catAI, func() models.ScannerPlugin { return &plugins.SlopsquattingPlugin{} }),
	plugin("mcp-exposure", catAI, func() models.ScannerPlugin { return &plugins.MCPExposurePlugin{} }),

	plugin("clickjacking", catMisconfig, func() models.ScannerPlugin { return &plugins.ClickjackingPlugin{} }),
	plugin("graphql", catMisconfig, func() models.ScannerPlugin { return &plugins.GraphQLPlugin{} }),
	plugin("swagger", catMisconfig, func() models.ScannerPlugin { return &plugins.SwaggerPlugin{} }),
	plugin("host-header", catMisconfig, func() models.ScannerPlugin { return &plugins.HostHeaderPlugin{} }),
	plugin("prometheus", catRecon, func() models.ScannerPlugin { return &plugins.PrometheusPlugin{} }),
	plugin("ssti", catInjection, func() models.ScannerPlugin { return &sstiengine.SSTIPlugin{} }),
	plugin("hsts", catMisconfig, func() models.ScannerPlugin { return &plugins.HSTSPlugin{} }),
	plugin("tomcat-manager", catAuth, func() models.ScannerPlugin { return &plugins.TomcatManagerPlugin{} }),
	plugin("editor-config", catMisconfig, func() models.ScannerPlugin { return &plugins.SensitiveConfigPlugin{} }),
	plugin("open-directory", catRecon, func() models.ScannerPlugin { return &plugins.PythonServerPlugin{} }),

	plugin("blind-rce", catInjection, func() models.ScannerPlugin { return &blindrceengine.BlindRCEPlugin{} }),
	plugin("xxe", catInjection, func() models.ScannerPlugin { return &plugins.XXEPlugin{} }),
	plugin("admin-bypass", catAuth, func() models.ScannerPlugin { return &plugins.AdminBypassPlugin{} }),
	plugin("crlf", catInjection, func() models.ScannerPlugin { return &plugins.CRLFPlugin{} }),
	plugin("dangerous-methods", catLogic, func() models.ScannerPlugin { return &plugins.DangerousMethodsPlugin{} }),
	plugin("java-deserialization", catInjection, func() models.ScannerPlugin { return &plugins.JavaDeserializationPlugin{} }),
	plugin("prototype-pollution", catInjection, func() models.ScannerPlugin { return &plugins.PrototypePollutionPlugin{} }),
	plugin("traversal", catInjection, func() models.ScannerPlugin { return &plugins.TraversalPlugin{} }),
	plugin("config-json", catMisconfig, func() models.ScannerPlugin { return &plugins.ConfigJsonPlugin{} }),

	plugin("kubelet", catCloud, func() models.ScannerPlugin { return &plugins.KubeletPlugin{} }),
	plugin("docker-registry", catCloud, func() models.ScannerPlugin { return &plugins.DockerRegistryPlugin{} }),
	plugin("jenkins", catAuth, func() models.ScannerPlugin { return &plugins.JenkinsPlugin{} }),
	plugin("redis", catCloud, func() models.ScannerPlugin { return &plugins.RedisPlugin{} }),
	plugin("mongodb", catCloud, func() models.ScannerPlugin { return &plugins.MongoPlugin{} }),
	plugin("elasticsearch", catCloud, func() models.ScannerPlugin { return &plugins.ElasticPlugin{} }),
	plugin("memcached", catCloud, func() models.ScannerPlugin { return &plugins.MemcachedPlugin{} }),

	plugin("ftp-anonymous", catCloud, func() models.ScannerPlugin { return &plugins.FTPAnonPlugin{} }),
	plugin("smtp-relay", catCloud, func() models.ScannerPlugin { return &plugins.SMTPRelayPlugin{} }),
	plugin("api-key", catVuln, func() models.ScannerPlugin { return &plugins.APIKeyPlugin{} }),
	plugin("secret-harvester", catVuln, func() models.ScannerPlugin { return &plugins.SecretHarvesterPlugin{} }),
	plugin("subdomain-takeover", catAuth, func() models.ScannerPlugin { return &subreaper.TakeoverPlugin{} }),
	plugin("viewstate", catAuth, func() models.ScannerPlugin { return &plugins.ViewStatePlugin{} }),
	plugin("laravel-env", catMisconfig, func() models.ScannerPlugin { return &plugins.LaravelEnvPlugin{} }),
	plugin("coldfusion", catMisconfig, func() models.ScannerPlugin { return &plugins.ColdFusionPlugin{} }),
	plugin("gitlab-user-enum", catAuth, func() models.ScannerPlugin { return &plugins.GitLabPlugin{} }),
	plugin("nginx-alias-traversal", catMisconfig, func() models.ScannerPlugin { return &plugins.NginxTraversalPlugin{} }),

	plugin("ssrf", catCloud, func() models.ScannerPlugin { return &ssrfengine.SSRFMetadataPlugin{} }),
	plugin("jwt", catAuth, func() models.ScannerPlugin { return &jwtengine.JWTWeaknessPlugin{} }),
	plugin("struts", catInjection, func() models.ScannerPlugin { return &plugins.StrutsPlugin{} }),
	plugin("terraform-state", catMisconfig, func() models.ScannerPlugin { return &plugins.TerraformPlugin{} }),
	plugin("websocket", catAuth, func() models.ScannerPlugin { return &plugins.WebSocketPlugin{} }),
	plugin("shadow-api", catAuth, func() models.ScannerPlugin { return &plugins.ShadowAPIPlugin{} }),

	plugin("request-smuggling", catLogic, func() models.ScannerPlugin { return &plugins.RequestSmugglingPlugin{} }),
	plugin("race-condition", catLogic, func() models.ScannerPlugin { return &plugins.RaceConditionPlugin{} }),
	plugin("cache-poisoning", catLogic, func() models.ScannerPlugin { return &plugins.WebCachePoisoningPlugin{} }),
	plugin("cache-deception", catLogic, func() models.ScannerPlugin { return &plugins.WCDPlugin{} }),
	{ID: "file-upload", Category: catLogic, Writes: true,
		New: func() models.ScannerPlugin { return &plugins.FileUploadPlugin{} }},
	plugin("wordpress-enum", catVuln, func() models.ScannerPlugin { return &plugins.WPEnumPlugin{} }),
	plugin("bypass-403", catAuth, func() models.ScannerPlugin { return &plugins.Bypass403Plugin{} }),
	plugin("bfla-bola", catAuth, func() models.ScannerPlugin { return &bflaengine.BFLABOLAPlugin{} }),
	plugin("ip-spoof", catLogic, func() models.ScannerPlugin { return &plugins.IPSpoofPlugin{} }),
	plugin("prompt-injection", catAI, func() models.ScannerPlugin { return &promptinjectionengine.PromptInjectionPlugin{} }),

	// ── Framework-specific security misconfiguration ──
	plugin("django", catFramework, func() models.ScannerPlugin { return &plugins.DjangoPlugin{} }),
	plugin("rails", catFramework, func() models.ScannerPlugin { return &plugins.RailsPlugin{} }),
	plugin("aspnet-core", catFramework, func() models.ScannerPlugin { return &plugins.AspNetCorePlugin{} }),
	plugin("express", catFramework, func() models.ScannerPlugin { return &plugins.ExpressJSPlugin{} }),
	plugin("nextjs", catFramework, func() models.ScannerPlugin { return &plugins.NextJSPlugin{} }),
	plugin("nestjs", catFramework, func() models.ScannerPlugin { return &plugins.NestJSPlugin{} }),
	plugin("fastapi", catFramework, func() models.ScannerPlugin { return &plugins.FastAPIPlugin{} }),
	plugin("symfony", catFramework, func() models.ScannerPlugin { return &plugins.SymfonyPlugin{} }),
	plugin("codeigniter", catFramework, func() models.ScannerPlugin { return &plugins.CodeIgniterPlugin{} }),
})

// heavyPlugins send thousands of requests per target (payload grids,
// wordlists): they get the Settings page's heavy engine time limit.
var heavyPlugins = map[string]bool{
	"sqli": true, "xss": true, "stored-xss": true, "nosqli": true, "lfi": true, "traversal": true, "ssti": true,
	"blind-rce": true, "ssrf": true, "dirbuster": true, "bruteforce": true, "idor": true, "bfla-bola": true,
}

// pluginByID and pluginByName index pluginCatalog.
var pluginByID, pluginByName = map[string]pd{}, map[string]pd{}

// buildCatalog fills each entry's Name from its plugin and indexes the list.
// A duplicate ID or name is a programming error: the filter would silently
// pick one of the two, so it panics at startup.
func buildCatalog(list []pd) []pd {
	for i := range list {
		list[i].Name = list[i].New().Name()
		list[i].Heavy = heavyPlugins[list[i].ID]
		d := list[i]
		if _, dup := pluginByID[d.ID]; dup {
			panic("plugin catalog: duplicate ID " + d.ID)
		}
		if _, dup := pluginByName[d.Name]; dup {
			panic("plugin catalog: duplicate name " + d.Name)
		}
		if !slices.Contains(categoryOrder, d.Category) {
			panic("plugin catalog: " + d.ID + " has unknown category " + d.Category)
		}
		pluginByID[d.ID] = d
		pluginByName[d.Name] = d
	}
	return list
}

// resolvePluginFilter turns the plugins= query (plugin IDs; Name()s from
// API callers written before v2.0.0) into the Name() set the engine filters
// on. "" and "ALL" mean no filter. An entry matching neither is kept as is,
// so a stale name still filters (to nothing) instead of widening the scan.
func resolvePluginFilter(raw string) string {
	if raw == "" || raw == "ALL" {
		return raw
	}
	parts := strings.Split(raw, ",")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if d, ok := pluginByID[p]; ok {
			p = d.Name
		}
		parts[i] = p
	}
	return strings.Join(parts, ",")
}

// onlyWrites reports whether every plugin a scan asks for (plugins=) needs
// the permission to write to the target.
func onlyWrites(raw string) bool {
	if raw == "" || raw == "ALL" {
		return false
	}
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if !pluginByID[p].Writes && !pluginByName[p].Writes {
			return false
		}
	}
	return true
}

// pluginGroup is one Plugins page section.
type pluginGroup struct {
	Category string `json:"category"`
	Plugins  []pd   `json:"plugins"`
}

// pluginGroups returns the catalog grouped by category in categoryOrder.
func pluginGroups() []pluginGroup {
	groups := make([]pluginGroup, 0, len(categoryOrder))
	for _, c := range categoryOrder {
		g := pluginGroup{Category: c}
		for _, d := range pluginCatalog {
			if d.Category == c && !d.OptIn {
				g.Plugins = append(g.Plugins, d)
			}
		}
		if len(g.Plugins) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}
