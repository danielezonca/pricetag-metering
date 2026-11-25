package dashboard

import (
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestAccountModelTableColumnsMatchColspan pins the Model detail table's header
// to its placeholder rows. The table is filled from four places: the static
// loading row in the markup plus the empty, load-failure and populated paths in
// JS. Adding or removing a column means touching the <thead> and all three
// colspan rows together, and getting one of them wrong renders a ragged row
// only in a state nobody loads on demand — so the mismatch is caught here
// instead of in a browser.
func TestAccountModelTableColumnsMatchColspan(t *testing.T) {
	page, err := fs.ReadFile(FS, "account.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)

	tbody := strings.Index(html, `id="model-rows"`)
	if tbody < 0 {
		t.Fatal("account.html: no #model-rows table body")
	}
	open := strings.LastIndex(html[:tbody], "<thead>")
	if open < 0 {
		t.Fatal("account.html: #model-rows has no preceding thead")
	}
	head := html[open+len("<thead>"):]
	close := strings.Index(head, "</thead>")
	if close < 0 {
		t.Fatal("account.html: unterminated thead before #model-rows")
	}
	columns := strings.Count(head[:close], "<th")
	if columns == 0 {
		t.Fatal("account.html: model detail thead has no columns")
	}

	// Every placeholder row names #model-rows within a few characters of its
	// colspan, in both the markup and the JS string it assigns.
	colspans := regexp.MustCompile(`model-rows[^\n]{0,60}colspan="(\d+)"`).FindAllStringSubmatch(html, -1)
	if len(colspans) != 3 {
		t.Fatalf("account.html: want 3 #model-rows placeholder rows (loading, empty, load failure), found %d", len(colspans))
	}
	for i, m := range colspans {
		span, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("account.html: colspan %q is not a number: %v", m[1], err)
		}
		if span != columns {
			t.Errorf("account.html: model detail has %d columns but placeholder row %d spans %d", columns, i+1, span)
		}
	}
}
