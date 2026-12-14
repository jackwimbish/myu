// Package appearance provides local artwork shared by public and signed-in views.
package appearance

import (
	"embed"
	"net/http"
)

//go:embed *.svg *.css
var files embed.FS

func Mount(mux *http.ServeMux) {
	mux.Handle("GET /assets/myu/", http.StripPrefix("/assets/myu/", http.FileServerFS(files)))
}
