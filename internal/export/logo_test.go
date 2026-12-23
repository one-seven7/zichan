package export

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"io"
	"testing"

	"zichan/internal/model"
)

// 最小合法 PNG（1x1 透明像素）。
const png1x1 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

func decode1x1(t *testing.T) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(png1x1)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLogoPackDocx(t *testing.T) {
	p := &model.Project{ID: "p1", Name: "logo-test"}
	ins := []ReportInput{{Proj: p, ToolVersion: "v6.17.0-test", Logo: decode1x1(t)}}
	data, err := FromReportWord(ins)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != mediaPart(t, zr, true) {
		t.Fatal("unreachable")
	}
}

func mediaPart(t *testing.T, zr *zip.Reader, want bool) error {
	found := false
	var docXML string
	for _, f := range zr.File {
		if f.Name == "word/media/image1.png" {
			found = true
		}
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			docXML = string(b)
		}
	}
	if found != want {
		t.Fatalf("media part presence=%v want %v", found, want)
	}
	if want && !bytes.Contains([]byte(docXML), []byte("wp:inline")) {
		t.Fatal("document.xml missing wp:inline drawing")
	}
	if want && !bytes.Contains([]byte(docXML), []byte(`r:embed="rId3"`)) {
		t.Fatal("document.xml missing blip rId3")
	}
	return nil
}

func TestNoLogoByteCompatible(t *testing.T) {
	p := &model.Project{ID: "p1", Name: "nologo-test"}
	data, err := FromReportWord([]ReportInput{{Proj: p, ToolVersion: "v6.17.0-test"}})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if err := mediaPart(t, zr, false); err != nil {
		t.Fatal(err)
	}
	// Content_Types 不得声明 png Default；rels 不得含图片关系
	for _, f := range zr.File {
		var body []byte
		if f.Name == "[Content_Types].xml" || f.Name == "word/_rels/document.xml.rels" {
			rc, _ := f.Open()
			body, _ = io.ReadAll(rc)
			rc.Close()
		} else {
			continue
		}
		if bytes.Contains(body, []byte("image1.png")) || bytes.Contains(body, []byte(`Extension="png"`)) {
			t.Fatalf("%s unexpectedly references logo part", f.Name)
		}
	}
}

func TestDecodeLogoDataURL(t *testing.T) {
	if _, ok := decodeLogoDataURL(""); ok {
		t.Fatal("empty should fail")
	}
	if _, ok := decodeLogoDataURL("data:image/jpeg;base64,"+png1x1); ok {
		t.Fatal("jpeg prefix should fail")
	}
	if b, ok := decodeLogoDataURL("data:image/png;base64,"+png1x1); !ok || len(b) == 0 {
		t.Fatal("valid png data url should pass")
	}
	if _, ok := decodeLogoDataURL("data:image/png;base64,!!!"); ok {
		t.Fatal("invalid base64 should fail")
	}
}
