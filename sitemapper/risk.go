package sitemapper

import (
	"cmp"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// ==========================================
// WHAT A REQUEST DOES TO THE SITE
// ==========================================
//
// The crawlers and the checks ask three things before they open a link, press
// a button or send a form: does it delete, pay or log out (Risky...), does it
// only ask for something (Lookup...), and is it a request that may leave
// something behind (Writes). The answers come from words, so they can be
// wrong: what is held back because of them is recorded and shown, never
// dropped in silence.

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var (
	// actingWords do their work wherever they stand, in a link as much as in a
	// form: GET /cart/remove?id=3 and GET /logout need no button.
	actingWords = wordSet(`delete remove destroy erase purge trash truncate wipe logout signout logoff unsubscribe deactivate terminate revoke uninstall shutdown reboot cancel discard
		sil silin kaldir kaldirin cikis oturumukapat iptal vazgec
		loschen abmelden eliminar borrar desconectar supprimer deconnexion`)

	// sendingWords are harmless in a link, which only opens the page, but not
	// in the address of a POST or on a button.
	sendingWords = wordSet(`transfer refund withdraw pay checkout purchase buy donate reset install setup restore restart payment
		ode odeme odemeyi odeyin havale bosalt dondur
		kaufen bezahlen comprar pagar acheter payer`)

	// labelWords are commitments a button makes.
	labelWords = wordSet(`confirm disable unregister onayla onayliyorum`)

	// idWords stand for "delete" in a name or an address ("btn-del",
	// "/item/del/5") and for something else in a sentence ("Tienda del Sol").
	idWords    = wordSet(`del rm ban`)
	idWordWith = wordSet(`item items btn button user users id account post comment record row file files image photo product link action all`)

	// aboutWords after an acting word make it the subject of a page: a refund
	// and cancellation policy, "how to delete your account" instructions.
	aboutWords = wordSet(`policy policies guide instructions faq help politikasi kosullari sartlari iade rehberi`)

	// nounAfter turns a word of sendingWords before it into a topic: "Payment
	// methods", "Setup guide", "Checkout options".
	nounAfter = wordSet(`method methods option options history guide guides info information detail details status page pages settings list terms policy faq help docs documentation tracking plan plans instructions wizard
		yontemi yontemleri secenekleri gecmisi bilgi bilgisi bilgileri detay detaylari kosullari rehberi sayfasi plani planlari`)
)

// riskyPairs are harmless words that are not in this company.
var riskyPairs = map[string]map[string]bool{
	"log":      wordSet(`out off`),
	"sign":     wordSet(`out off`),
	"opt":      wordSet(`out`),
	"place":    wordSet(`order orders bid`),
	"order":    wordSet(`now`),
	"submit":   wordSet(`order payment`),
	"close":    wordSet(`account ticket case order store shop project session my your`),
	"clear":    wordSet(`cart basket all data history database cache logs log everything`),
	"empty":    wordSet(`cart basket trash bin`),
	"reset":    wordSet(`password all data`),
	"drop":     wordSet(`table database collection index user`),
	"satin":    wordSet(`al alin`),
	"siparis":  wordSet(`ver onayla tamamla`),
	"siparisi": wordSet(`ver onayla tamamla gonder`),
	"oturumu":  wordSet(`kapat sonlandir bitir`),
	"hesabi":   wordSet(`kapat dondur`),
	"hesabimi": wordSet(`kapat dondur`),
	"sepeti":   wordSet(`temizle bosalt`),
	"tumunu":   wordSet(`temizle bosalt`),
	"gecmisi":  wordSet(`temizle`),
	"cerrar":   wordSet(`sesion`),
}

// foldRune maps letters with marks to the plain ones, so that one spelling in
// the lists covers "ÇIKIŞ", "Çıkış" and "cikis": lower-casing alone turns the
// Turkish capital I into i, and the word was not recognized.
var foldRune = func() map[rune]rune {
	m := map[rune]rune{'\u0130': 'i', 'ı': 'i', 'ß': 's'}
	for plain, marked := range map[rune]string{
		'a': "àáâãäå", 'c': "ç", 'e': "èéêë", 'g': "ğ", 'i': "ìíîï", 'n': "ñ", 'o': "òóôõöø", 's': "ş", 'u': "ùúûü", 'y': "ýÿ",
	} {
		for _, r := range marked {
			m[r] = plain
			m[unicode.ToUpper(r)] = plain
		}
	}
	return m
}()

// words splits s at everything that is not a letter and at camelCase humps,
// in lower case and without marks.
func words(s string) []string {
	var sb strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if !unicode.IsLetter(r) {
			if !unicode.Is(unicode.Mn, r) { // a mark of its own ("s" + cedilla)
				sb.WriteByte(' ')
			}
			continue
		}
		if unicode.IsUpper(r) && i > 0 {
			next := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(rs[i-1]) || (unicode.IsUpper(rs[i-1]) && next) {
				sb.WriteByte(' ')
			}
		}
		if f, ok := foldRune[r]; ok {
			r = f
		}
		sb.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(sb.String())
}

// acting reports whether w says that something is deleted, ended or undone.
// "deleteuser" and "removeitem" count too, "deleted" and "removed" do not.
func acting(w string) bool {
	if actingWords[w] {
		return true
	}
	for _, p := range []string{"delete", "remove", "logout", "unsubscribe"} {
		if rest, ok := strings.CutPrefix(w, p); ok && rest != "d" && rest != "r" && rest != "s" {
			return true
		}
	}
	return false
}

// shortDelete reports whether w[i] is one of idWords used as a command: on its
// own, or next to what it deletes.
func shortDelete(w []string, i int) bool {
	return idWords[w[i]] && (len(w) == 1 || (i > 0 && idWordWith[w[i-1]]) || (i+1 < len(w) && idWordWith[w[i+1]]))
}

func paired(w []string, i int) bool { return i+1 < len(w) && riskyPairs[w[i]][w[i+1]] }

// pathWords are the words of an address' path, one list per segment.
func pathWords(p string) [][]string {
	var out [][]string
	for _, seg := range strings.Split(p, "/") {
		if w := words(strings.TrimSuffix(seg, path.Ext(seg))); len(w) > 0 {
			out = append(out, w)
		}
	}
	return out
}

// routeKeys are query parameters that choose what an address does, the way a
// path does elsewhere: index.php?route=account/delete.
var routeKeys = wordSet(`action act do op operation cmd command task func function method mode event route r controller module page option view submit process`)

// routeParts returns the words of a query that choose what the address does:
// the values of routeKeys, and parameters that are a command themselves
// ("?logout", "?delete=5"). Everything else in a query is data.
func routeParts(rawQuery string) (values, names [][]string) {
	q, _ := url.ParseQuery(rawQuery)
	for k, vals := range q {
		w := words(k)
		if len(w) == 0 {
			continue
		}
		if routeKeys[strings.Join(w, "")] {
			for _, v := range vals {
				if len(v) <= 60 {
					values = append(values, pathWords(v)...)
				}
			}
			continue
		}
		names = append(names, w)
	}
	return values, names
}

// actsInLink reports whether the words of one address part delete something
// or log out.
func actsInLink(w []string) bool {
	for i, x := range w {
		if slices.ContainsFunc(w[i+1:], func(y string) bool { return aboutWords[y] }) {
			continue
		}
		if acting(x) || shortDelete(w, i) {
			return true
		}
		if (x == "log" || x == "sign" || x == "opt") && paired(w, i) {
			return true
		}
	}
	return false
}

// RiskyLink reports whether merely opening u may delete something or end the
// session.
func RiskyLink(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return true
	}
	values, names := routeParts(p.RawQuery)
	return slices.ContainsFunc(pathWords(p.Path), actsInLink) || slices.ContainsFunc(values, actsInLink) ||
		slices.ContainsFunc(names, func(w []string) bool { return len(w) <= 2 && actsInLink(w) })
}

// RiskyURL reports whether sending data to u may do what RiskyLink looks for,
// or pay for something or set the site up anew.
func RiskyURL(u string) bool {
	if RiskyLink(u) {
		return true
	}
	p, err := url.Parse(u)
	if err != nil {
		return true
	}
	sends := func(w []string) bool {
		for i, x := range w {
			if (sendingWords[x] && !isTopic(w, i)) || paired(w, i) {
				return true
			}
		}
		return false
	}
	values, _ := routeParts(p.RawQuery)
	return slices.ContainsFunc(pathWords(p.Path), sends) || slices.ContainsFunc(values, sends)
}

// isTopic reports whether the word after w[i] makes it a topic and not an
// action: "payment methods".
func isTopic(w []string, i int) bool { return i+1 < len(w) && nounAfter[w[i+1]] }

// EndsSession reports whether opening u logs the visitor out.
func EndsSession(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	values, names := routeParts(p.RawQuery)
	return slices.ContainsFunc(pathWords(p.Path), endsSession) || slices.ContainsFunc(values, endsSession) || slices.ContainsFunc(names, endsSession)
}

func endsSession(w []string) bool {
	for i, x := range w {
		if strings.HasPrefix(x, "logout") || x == "signout" || x == "logoff" || x == "cikis" || x == "abmelden" || x == "deconnexion" ||
			((x == "log" || x == "sign" || x == "oturumu") && paired(w, i)) {
			return true
		}
	}
	return false
}

// RiskyText reports whether the text on a button or link says that it
// deletes, pays, orders or logs out.
func RiskyText(s string) bool { return riskyText(words(s)) }

func riskyText(w []string) bool {
	for i, x := range w {
		if acting(x) || labelWords[x] || paired(w, i) || shortDelete(w, i) {
			return true
		}
		if sendingWords[x] && x != "setup" && x != "install" && !isTopic(w, i) {
			return true
		}
	}
	return false
}

// RiskyLinkText reports whether a link's own text says that opening it deletes
// something or logs out: <a href="/admin?id=5&do=3">Sil</a>. A longer text is
// a headline ("How to delete a file").
func RiskyLinkText(s string) bool {
	w := words(s)
	return len(w) <= 3 && actsInLink(w)
}

// LogoutText reports whether the text on a button or link says that it logs
// out.
func LogoutText(s string) bool { return endsSession(words(s)) }

// RiskyName reports whether an element's id, class, script or the like names
// such an action ("btn-del", "deleteUser(5)").
func RiskyName(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`;,()'"/`, r) }) {
		w := words(part)
		if riskyText(w) || actsInLink(w) {
			return true
		}
	}
	return false
}

// Risky reports whether sending the form could delete something, end the
// session or move money. No check submits such a form by itself.
func (f Form) Risky() bool {
	if RiskyURL(f.Action) {
		return true
	}
	for _, in := range f.Inputs {
		if in.Type == "hidden" && !in.IsToken() && len(in.Value) < 40 && (RiskyName(in.Value) || (routeKeys[strings.ToLower(in.Name)] && RiskyURL("/"+in.Value))) {
			return true
		}
	}
	_, ok := f.button()
	return !ok && len(f.Submits) > 0
}

// Deletes reports whether sending the form deletes something or ends the
// session, whatever else it may do.
func (f Form) Deletes() bool {
	if RiskyLink(f.Action) {
		return true
	}
	for _, in := range f.Inputs {
		if in.Type == "hidden" && !in.IsToken() && len(in.Value) < 40 && (actsInLink(words(in.Value)) || (routeKeys[strings.ToLower(in.Name)] && RiskyLink("/"+in.Value))) {
			return true
		}
	}
	return len(f.Submits) > 0 && !slices.ContainsFunc(f.Submits, func(b FormSubmit) bool {
		return !actsInLink(words(b.Name)) && !actsInLink(words(b.Value)) && !actsInLink(words(b.Label)) && !RiskyLink(b.Action)
	})
}

// button is the submit button to press: the first that is harmless by its
// name, value and label. An edit page often has Save and Delete in one form.
func (f Form) button() (FormSubmit, bool) {
	for _, b := range f.Submits {
		if b.Action == "" && !RiskyName(b.Name) && !RiskyText(b.Value) && !RiskyText(b.Label) {
			return b, true
		}
	}
	return FormSubmit{}, false
}

// ==========================================
// ASKING OR STORING
// ==========================================

var (
	// lookupWords in the address or button of a form mean that it asks for
	// something and stores nothing.
	lookupWords = wordSet(`search find filter query lookup login signin auth authenticate get list load fetch check track tracking status show view suggest autocomplete calculate validate verify graphql
		ara arama sorgu sorgula bul listele filtrele giris hesapla takip`)

	// storeWords beside them say the opposite: "Get in touch", /auth/register,
	// /status/update, "Beni Ara" (call me).
	storeWords = wordSet(`add create new insert update edit save store register registration signup join invite comment post send contact touch started quote reply upload import subscribe book apply vote like share message request feedback review rate set change modify forgot approve publish notify notified demo access demand newsletter enroll
		beni bizi sizi kaydet ekle gonder guncelle olustur kayit kaydol uye yorum talep basvur basvuru iletisim teklif randevu abone degistir`)
)

// plainWords on a button say nothing: a search is sent with "Submit" or
// "Apply" as well.
var plainWords = wordSet(`submit send gonder apply new`)

// asks reports whether w is the name of something that only asks, and whether
// it says anything about that at all.
func asks(w []string) (yes, known bool) {
	for i, x := range w {
		if storeWords[x] || (x == "check" && i+1 < len(w) && (w[i+1] == "in" || w[i+1] == "out")) ||
			(x == "sign" && i+1 < len(w) && w[i+1] == "up") || (x == "get" && i+1 < len(w) && w[i+1] == "in") {
			return false, true
		}
	}
	for i, x := range w {
		if lookupWords[x] || (x == "in" && i > 0 && (w[i-1] == "log" || w[i-1] == "sign")) {
			return true, true
		}
	}
	return false, false
}

// LookupURL reports whether requests to u only ask for something. The last
// part of the address that says anything decides: /post/search asks,
// /auth/register does not.
func LookupURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	values, _ := routeParts(p.RawQuery)
	for _, parts := range [][][]string{values, pathWords(p.Path)} {
		for _, w := range slices.Backward(parts) {
			if yes, known := asks(w); known {
				return yes
			}
		}
	}
	return false
}

// Lookup reports whether the form only asks for something: a search, a
// filter, a login. Every other form may store what it gets or mail it to
// someone, so a check that sends it needs the permission to write
// (RunContext.WritesAllowed).
func (f Form) Lookup() bool {
	passwords := 0
	for _, in := range f.Inputs {
		switch in.Type {
		case "textarea", "file":
			return false
		case "password":
			passwords++
		}
	}
	if passwords > 0 && (passwords > 1 || len(f.Inputs) > 6) {
		return false
	}
	if b, ok := f.button(); ok {
		w := slices.DeleteFunc(words(b.Name+" "+b.Label), func(x string) bool { return plainWords[x] })
		if yes, known := asks(w); known {
			return yes
		}
	}
	return LookupURL(f.Action)
}

// ==========================================
// REQUESTS
// ==========================================

// address is u without what changes from one page load to the next: the
// fragment and the data in the query. What the query says about the action
// stays, since index.php?route=search and index.php?route=contact are two
// pages.
func address(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	var keep []string
	for k, vals := range p.Query() {
		kept := k
		if w := words(k); len(w) > 0 && routeKeys[strings.Join(w, "")] {
			for _, v := range vals {
				if _, err := strconv.Atoi(v); err != nil {
					kept += "=" + v
				}
			}
		}
		keep = append(keep, kept)
	}
	slices.Sort(keep)
	p.RawQuery, p.Fragment = strings.Join(keep, "&"), ""
	return p.String()
}

// routeValue is what the name of an action looks like. Anything else in its
// place is a payload of ours.
var routeValue = regexp.MustCompile(`^[\w./-]{1,60}$`)

// route is address without the parameters that are only data, and without
// scheme and host.
func route(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	var keep []string
	for k, vals := range p.Query() {
		if w := words(k); len(w) > 0 && routeKeys[strings.Join(w, "")] {
			for _, v := range vals {
				if _, err := strconv.Atoi(v); err != nil && routeValue.MatchString(v) {
					keep = append(keep, k+"="+v)
				}
			}
		}
	}
	slices.Sort(keep)
	dir := strings.TrimSuffix(p.Path, "/")
	return dir + "?" + strings.Join(keep, "&")
}

// ShortAddress is u as a list of skipped addresses shows it: the path, and
// what the query says about the action.
func ShortAddress(u string) string {
	return cmp.Or(strings.TrimSuffix(route(u), "?"), "/")
}

// LeftAlone reports whether u lies behind a button or link that the crawler
// left alone, because it may delete, pay or log out.
func LeftAlone(host, method, u string) bool {
	sm := GetSiteMap(host)
	return sm != nil && verdict(sm, "left", method, u, leftAloneAt)
}

// DeletesAt reports whether the crawl knows that sending data to u deletes
// something: its button or its address says so.
func DeletesAt(host, method, u string) bool {
	sm := GetSiteMap(host)
	if sm == nil || method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return false
	}
	return verdict(sm, "deletes", method, u, func(sm *SiteMap, method, u string) bool {
		at := route(u)
		return slices.ContainsFunc(sm.Endpoints, func(e Endpoint) bool {
			if !e.Deletes() {
				return false
			}
			// Many sites also take as POST what the link sends as GET.
			if e.Method == http.MethodGet {
				return covers(e.URL, u) || (RiskyLink(e.URL) && route(e.URL) == at)
			}
			return e.Method == method && route(e.URL) == at
		}) || slices.ContainsFunc(sm.Forms, func(f Form) bool {
			return f.Method == method && f.Deletes() && route(f.Action) == at
		})
	})
}

// verdicts keeps the answers about the current site maps. A scan asks before
// each of its requests, tens of thousands of them at the same few addresses,
// and an answer goes through the whole map.
var verdicts struct {
	sync.Mutex
	m map[verdictKey]bool
}

type verdictKey struct {
	sm                     *SiteMap
	endpoints, forms       int // the map may still grow
	about, method, address string
}

func verdict(sm *SiteMap, about, method, u string, find func(*SiteMap, string, string) bool) bool {
	key := verdictKey{sm, len(sm.Endpoints), len(sm.Forms), about, method, address(u)}
	verdicts.Lock()
	v, known := verdicts.m[key]
	verdicts.Unlock()
	if known {
		return v
	}
	v = find(sm, method, u)
	verdicts.Lock()
	if verdicts.m == nil || len(verdicts.m) > 20000 {
		verdicts.m = map[verdictKey]bool{}
	}
	verdicts.m[key] = v
	verdicts.Unlock()
	return v
}

func leftAloneAt(sm *SiteMap, method, u string) bool {
	at := route(u)
	if method != http.MethodGet {
		return slices.ContainsFunc(sm.Endpoints, func(e Endpoint) bool { return e.harmful() && route(e.URL) == at })
	}
	if slices.ContainsFunc(sm.Endpoints, func(e Endpoint) bool {
		return e.Method == http.MethodGet && RiskyLink(e.URL) && (route(e.URL) == at || covers(e.URL, u))
	}) {
		return true
	}
	if !slices.ContainsFunc(sm.Endpoints, func(e Endpoint) bool { return e.harmful() && (route(e.URL) == at || covers(e.URL, u)) }) {
		return false
	}
	// "/admin?id=5&do=3" says "Delete", "/admin" is an ordinary page.
	same := address(u)
	return !slices.ContainsFunc(sm.Pages, func(p Page) bool { return p.StatusCode > 0 && address(p.URL) == same })
}

// harmful reports whether the endpoint lies behind a button or link that may
// delete, pay or log out.
func (e Endpoint) harmful() bool { return e.NotOpened != "" && e.NotOpened != HeldClick }

// Deletes reports whether the endpoint deletes something or ends the session,
// by its address or by the button that leads to it.
func (e Endpoint) Deletes() bool {
	return RiskyLink(e.URL) || e.Method == http.MethodDelete || (e.harmful() && actsInLink(words(e.NotOpened)))
}

// covers reports whether u is e with other data: the same path, every
// parameter of e, and the same action where e names one.
func covers(e, u string) bool {
	a, errA := url.Parse(e)
	b, errB := url.Parse(u)
	if errA != nil || errB != nil || strings.TrimSuffix(a.Path, "/") != strings.TrimSuffix(b.Path, "/") {
		return false
	}
	q := b.Query()
	for k, vals := range a.Query() {
		if !q.Has(k) {
			return false
		}
		if w := words(k); len(w) == 0 || !routeKeys[strings.Join(w, "")] {
			continue
		}
		for _, v := range vals {
			if _, err := strconv.Atoi(v); err != nil && !slices.Contains(q[k], v) {
				return false
			}
		}
	}
	return true
}

// HeldClick is Endpoint.NotOpened for a request that an ordinary button set
// off and that was not sent, because it may store something.
const HeldClick = "the request of a button"

// Writes reports whether a request may change something on the site: one with
// a method made for that, a POST to an address the crawl knows as one that
// stores what it gets, or a link the crawl knows as one that deletes. A
// request to a guessed address is left to the check that guesses.
func Writes(host, method, u string) bool {
	switch method {
	case http.MethodPut, http.MethodPatch, http.MethodDelete, "MKCOL", "MOVE", "COPY", "PROPPATCH":
		return true
	case http.MethodPost:
		if p, err := url.Parse(u); err != nil || RiskyURL((&url.URL{Path: p.Path}).String()) {
			return true
		}
	case http.MethodGet:
	default:
		return false
	}
	sm := GetSiteMap(host)
	return sm != nil && verdict(sm, "writes", method, u, writesAt)
}

func writesAt(sm *SiteMap, method, u string) bool {
	at := route(u)
	if leftAloneAt(sm, method, u) {
		return true
	}
	if method == http.MethodGet {
		return false
	}
	known := false
	for _, f := range sm.Forms {
		if f.Method == http.MethodPost && route(f.Action) == at {
			if known = true; f.Risky() || !f.Lookup() {
				return true
			}
		}
	}
	if known {
		return false
	}
	return slices.ContainsFunc(sm.Endpoints, func(e Endpoint) bool {
		return e.Method == http.MethodPost && route(e.URL) == at && !LookupURL(e.URL)
	})
}
