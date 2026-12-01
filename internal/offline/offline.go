// Package offline writes an offline copy: the UI page with mhp's handlers compiled to WebAssembly and a snapshot of
// the recorded data embedded, so it can be opened from a file and queried (time ranges, Explore, reports) without
// mhp. Build the WebAssembly part first: go generate ./internal/offline
package offline

//go:generate sh gen.sh

import (
	"bytes"
	"embed"
	"encoding/base64"
	"fmt"
	"io"
)

//go:embed mhp.wasm.zst fzstd.js wasm_exec.js boot.js
var files embed.FS

// Write writes the page: index is the UI page; snapshot streams the zstd-compressed snapshot.
func Write(w io.Writer, index []byte, snapshot func(io.Writer) error) error {
	at := bytes.Index(index, []byte("<script>\nconst $="))
	if at < 0 {
		return fmt.Errorf("offline: UI script not found in index.html")
	}
	head := bytes.Replace(index[:at], []byte("mhp live memory</title>"), []byte("mhp offline copy</title>"), 1)
	head = bytes.Replace(head, []byte("<h1>mhp live memory</h1>"), []byte("<h1>mhp offline copy</h1>"), 1)
	if _, err := w.Write(head); err != nil {
		return err
	}
	// before the large blocks below, so the browser can paint it while it is still reading the file
	io.WriteString(w, loading)
	runtime, _ := files.ReadFile("wasm_exec.js")
	boot, _ := files.ReadFile("boot.js")
	unzstd, _ := files.ReadFile("fzstd.js") // unpacks the wasm (vendored, MIT: fzstd.LICENSE)
	wasm, _ := files.ReadFile("mhp.wasm.zst")
	fmt.Fprintf(w, "<script>\n%s\n</script>\n<script>\n%s</script>\n<script id=\"mhp-wasm\" type=\"application/octet-stream\">", runtime, unzstd)
	if err := b64(w, func(e io.Writer) error { _, err := e.Write(wasm); return err }); err != nil {
		return err
	}
	io.WriteString(w, "</script>\n<script id=\"mhp-data\" type=\"application/octet-stream\">")
	if err := b64(w, snapshot); err != nil {
		return err
	}
	fmt.Fprintf(w, "</script>\n<script>\n%s</script>\n", boot)
	_, err := w.Write(index[at:])
	return err
}

// loading covers the page until the UI has drawn the copy's data (boot.js removes it, or shows why it failed).
const loading = `<div id="mhp-loading" role="status" aria-live="polite"><i class="mhp-spin"></i><b>mhp offline copy</b><span id="mhp-loading-t">reading the file…</span></div>
<style>
#mhp-loading{position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;
 background:color-mix(in srgb,var(--bg) 90%,transparent);font:13px var(--mono);color:var(--ink2);transition:opacity .25s}
#mhp-loading b{font:600 15px var(--disp);letter-spacing:.08em;text-transform:uppercase;color:var(--fg)}
#mhp-loading.done{opacity:0;pointer-events:none}
#mhp-loading.fail .mhp-spin{animation:none;border-color:var(--bad)}
#mhp-loading.fail span{color:var(--bad);max-width:min(560px,90vw);text-align:center}
.mhp-spin{width:34px;height:34px;box-sizing:border-box;border-radius:50%;border:3px solid var(--line2);border-top-color:var(--acc);animation:mhp-spin .8s linear infinite}
@keyframes mhp-spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.mhp-spin{animation-duration:2.4s}}
</style>
`

func b64(w io.Writer, fill func(io.Writer) error) error {
	e := base64.NewEncoder(base64.StdEncoding, w)
	if err := fill(e); err != nil {
		return err
	}
	return e.Close()
}
