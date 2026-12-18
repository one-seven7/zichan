package export

// word.go — Word（docx）报告 OOXML 基础层（对齐模板《公网资产整理.docx》）。
// 版式常量、动态 XML 元素构件、表格/分节构件与 zip 打包；报告内容组装见 word_build.go。
// 不依赖任何第三方库：纯 Go 手写 word/document.xml，zip 即 docx，Word/WPS 直接打开。
// v6.13.3：单倍行距修复（lineRule=auto 的 240=单倍语义此前被当 twips 按字号缩放）、
// 标题大纲级别（导航窗格/目录域可识别）、目录页（TOC 域 + settings.xml updateFields）、
// settings 部件打包（zip 四件套）。

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
)

// ---------- 版式常量（与模板逐项核对） ----------

// 模板全文宋体、A4、页边距：上下 1440、左右 1800 twips。
const (
	wordFont    = "宋体"
	wordPgMarW  = "11906" // A4 宽（twips）
	wordPgMarH  = "16838" // A4 高
	wordMarTB   = "1440"  // 上下边距
	wordMarLR   = "1800"  // 左右边距
	wordSzTitle = "52"    // 封面标题 26pt（半点）
	wordSzBody  = "24"    // 正文 12pt
)

// 清单表列宽（模板正文表实测 675/2242/3191/1936/1582）与封面表列宽（1775/5772）。
var (
	wordGridList  = []int{675, 2242, 3191, 1936, 1600}
	wordGridCover = []int{1775, 5772}
)

// docHeaders 模板清单表列头。
var docHeaders = []string{"序号", "域名", "状态/title", "危害", "修改建议"}

// wordDocRelID document.xml 在根关系中的 ID。
const wordDocRelID = "rId1"

// ---------- 动态 XML 元素构件 ----------

// xmlNameCleaner OOXML 元素/属性名清洗兜底（名字全部来自源码常量）。
var xmlNameCleaner = regexp.MustCompile(`[^A-Za-z0-9_.:-]`)

// xmlElemName 元素 / 属性名兜底清洗。
func xmlElemName(s string) string {
	return xmlNameCleaner.ReplaceAllString(s, "_")
}

// wT <w:t> 文本运行内容（xml:space=preserve 保留首尾空格；转义由 encoding/xml 完成）。
type wT struct {
	XMLName xml.Name `xml:"w:t"`
	Space   string   `xml:"xml:space,attr,omitempty"`
	Text    string   `xml:",chardata"`
}

// wInstrText <w:instrText> 域指令文本（mk 的字符串兜底只会包成 w:t，
// TOC 等域指令必须用 instrText 承载，单独构造）。
type wInstrText struct {
	XMLName xml.Name `xml:"w:instrText"`
	Space   string   `xml:"xml:space,attr,omitempty"`
	Text    string   `xml:",chardata"`
}

// wEl 通用 OOXML 元素（名字 / 属性 / 子节点三开放），配合 mk / mkAttrs 使用。
type wEl struct {
	XMLName  xml.Name
	Attrs    []xml.Attr
	Children []any
}

// MarshalXML 自定义序列化：动态属性列表用 ,any,attr 不可靠，自己写最稳。
func (el *wEl) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Name = el.XMLName
	start.Attr = el.Attrs
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	for _, c := range el.Children {
		if err := e.Encode(c); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

// mk 构造一个 OOXML 元素；字符串子项自动包成保留空格的 <w:t>（控制字符兜底剔除，
// 防异常数据让 Word 报文档损坏）。
func mk(tag string, attrs []xml.Attr, children ...any) *wEl {
	el := &wEl{XMLName: xml.Name{Local: xmlElemName(tag)}, Attrs: attrs}
	for _, c := range children {
		if s, ok := c.(string); ok {
			el.Children = append(el.Children, &wT{Space: "preserve", Text: stripCtl(s)})
		} else {
			el.Children = append(el.Children, c)
		}
	}
	return el
}

// stripCtl 剔除 XML 1.0 非法控制字符（保留 \t \n \r）。
func stripCtl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return -1
		}
		return r
	}, s)
}

// mkAttrs 构造属性列表（键值成对传入；键名同样过白名单清洗）。
func mkAttrs(pairs ...string) []xml.Attr {
	out := make([]xml.Attr, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, xml.Attr{Name: xml.Name{Local: xmlElemName(pairs[i])}, Value: pairs[i+1]})
	}
	return out
}

// ---------- 段落 / 表格构件（模板版式） ----------

// wordRun 一个 <w:r>：统一宋体；bold 加粗；szHalf 半点字号（空 = 继承默认）。
func wordRun(text string, bold bool, szHalf string) *wEl {
	rpr := mk("w:rPr", nil, mk("w:rFonts", mkAttrs("w:ascii", wordFont, "w:eastAsia", wordFont)))
	if bold {
		rpr.Children = append(rpr.Children, mk("w:b", nil))
	}
	if szHalf != "" {
		rpr.Children = append(rpr.Children, mk("w:sz", mkAttrs("w:val", szHalf)))
	}
	return mk("w:r", nil, rpr, text)
}

// wordPara 段落：可选对齐（center 等），统一单倍行距。
// v6.13.3 修复：原实现按字号缩放行距（line=字号半点值*30），而 lineRule="auto"
// 的语义是 240=单倍行距的倍数——12pt 正文算出 720（三倍行距）、封面标题 1560
// （6.5 倍），工具整理逐行列表上下间隔过大。改为固定单倍行距，标题观感由字号保证。
func wordPara(jc string, children ...any) *wEl {
	ppr := mk("w:pPr", nil)
	if jc != "" {
		ppr.Children = append(ppr.Children, mk("w:jc", mkAttrs("w:val", jc)))
	}
	ppr.Children = append(ppr.Children, mk("w:spacing", mkAttrs("w:line", "240", "w:lineRule", "auto")))
	kids := make([]any, 0, len(children)+1)
	kids = append(kids, ppr)
	kids = append(kids, children...)
	return mk("w:p", nil, kids...)
}

// paraTitle 封面大标题：居中 26pt 宋体。
func paraTitle(text string) *wEl {
	return wordPara("center", wordRun(text, false, wordSzTitle))
}

// wordParaHeading 带大纲级别的标题段落（outlineLvl：0=一级 / 1=二级）。
// Word 导航窗格与目录域（TOC）按大纲级别识别章节——此前面板「暂无目录」
// 即因章/节标题只是普通段落、无任何大纲信息。
func wordParaHeading(text string, outline int) *wEl {
	p := wordPara("", wordRun(text, false, ""))
	ppr := p.Children[0].(*wEl)
	// outlineLvl 在 pPr 子元素序中位于 jc 之后，追加在尾部即符合 schema 顺序。
	ppr.Children = append(ppr.Children, mk("w:outlineLvl", mkAttrs("w:val", strconv.Itoa(outline))))
	return p
}

// paraH2 章标题「N.项目名」（模板 P[2]，默认对齐常规字重；一级大纲）。
func paraH2(text string) *wEl {
	return wordParaHeading(text, 0)
}

// paraH3 根域名小节标题（模板 P[3]；二级大纲）。
func paraH3(text string) *wEl {
	return wordParaHeading(text, 1)
}

// paraBody12 正文 12pt 段落（工具整理章节逐行）。
func paraBody12(text string) *wEl {
	return wordPara("", wordRun(text, false, wordSzBody))
}

// paraTOCTitle 目录页标题「目  录」（居中加粗）。
func paraTOCTitle() *wEl {
	return wordPara("center", wordRun("目  录", true, wordSzBody))
}

// paraTOCField 目录域段落：TOC 取 1-2 级大纲（章 paraH2 / 小节 paraH3），
// w:dirty 提示该域需重算；条目实际生成依赖 settings.xml 的 updateFields——
// Word/WPS 打开文档时自动更新域（也可全选后按 F9），无需手动排版目录。
func paraTOCField() *wEl {
	rpr := mk("w:rPr", nil,
		mk("w:rFonts", mkAttrs("w:ascii", wordFont, "w:eastAsia", wordFont)),
		mk("w:sz", mkAttrs("w:val", wordSzBody)))
	return mk("w:p", nil,
		mk("w:pPr", nil, mk("w:spacing", mkAttrs("w:line", "240", "w:lineRule", "auto"))),
		mk("w:r", nil, rpr, mk("w:fldChar", mkAttrs("w:fldCharType", "begin", "w:dirty", "true"))),
		mk("w:r", nil, rpr, &wInstrText{Space: "preserve", Text: ` TOC \o "1-2" \h \z \u `}),
		mk("w:r", nil, rpr, mk("w:fldChar", mkAttrs("w:fldCharType", "separate"))),
		mk("w:r", nil, rpr, "（在 Word/WPS 中打开本文档并允许更新域，即可自动生成目录；也可全选后按 F9 刷新）"),
		mk("w:r", nil, rpr, mk("w:fldChar", mkAttrs("w:fldCharType", "end"))),
	)
}

// wordBorders 单线全边框（模板表格带全边框）。
func wordBorders() *wEl {
	b := func(tag string) *wEl {
		return mk(tag, mkAttrs("w:val", "single", "w:sz", "4", "w:space", "0", "w:color", "auto"))
	}
	return mk("w:tblBorders", nil,
		b("w:top"), b("w:left"), b("w:bottom"), b("w:right"),
		b("w:insideH"), b("w:insideV"))
}

// mkTable 模板五列清单表：固定布局 + 全边框 + 模板列宽，表头行加粗；
// 序号列由调用方在 rows 中直接给出（每张表从 1 重新编号，模板口径）。
func mkTable(headers []string, rows [][]string) *wEl {
	widths := wordGridList
	total := 0
	for _, wd := range widths {
		total += wd
	}
	pr := mk("w:tblPr", nil,
		mk("w:tblW", mkAttrs("w:w", strconv.Itoa(total), "w:type", "dxa")),
		mk("w:tblLayout", mkAttrs("w:type", "fixed")),
		wordBorders(),
	)
	grid := mk("w:tblGrid", nil)
	for _, wd := range widths {
		grid.Children = append(grid.Children, mk("w:gridCol", mkAttrs("w:w", strconv.Itoa(wd))))
	}
	cell := func(text string, bold bool, i int) *wEl {
		tcPr := mk("w:tcPr", nil, mk("w:tcW", mkAttrs("w:w", strconv.Itoa(widths[i]), "w:type", "dxa")))
		return mk("w:tc", nil, tcPr, mk("w:p", nil, wordRun(text, bold, "")))
	}
	trs := make([]any, 0, len(rows)+3)
	trs = append(trs, pr, grid)
	hc := make([]any, 0, len(headers))
	for i, h := range headers {
		hc = append(hc, cell(h, true, i))
	}
	trs = append(trs, mk("w:tr", nil, hc...))
	for _, r := range rows {
		cells := make([]any, 0, len(r))
		for i, c := range r {
			w := 0
			if i < len(widths) {
				w = i
			}
			cells = append(cells, cell(c, false, w))
		}
		trs = append(trs, mk("w:tr", nil, cells...))
	}
	return mk("w:tbl", nil, trs...)
}


// coverTable 封面字段两列表（1775/5772，常规字重，同清单表边框观感）。
func coverTable(rows [][2]string) *wEl {
	total := wordGridCover[0] + wordGridCover[1]
	pr := mk("w:tblPr", nil,
		mk("w:tblW", mkAttrs("w:w", strconv.Itoa(total), "w:type", "dxa")),
		mk("w:tblLayout", mkAttrs("w:type", "fixed")),
		wordBorders(),
	)
	grid := mk("w:tblGrid", nil,
		mk("w:gridCol", mkAttrs("w:w", strconv.Itoa(wordGridCover[0]))),
		mk("w:gridCol", mkAttrs("w:w", strconv.Itoa(wordGridCover[1]))))
	trs := make([]any, 0, len(rows)+2)
	trs = append(trs, pr, grid)
	for _, r := range rows {
		trs = append(trs, mk("w:tr", nil,
			coverCell(r[0], wordGridCover[0]),
			coverCell(r[1], wordGridCover[1])))
	}
	return mk("w:tbl", nil, trs...)
}

// coverCell 封面单元格（标签列 / 内容列）。
func coverCell(text string, width int) *wEl {
	tcPr := mk("w:tcPr", nil, mk("w:tcW", mkAttrs("w:w", strconv.Itoa(width), "w:type", "dxa")))
	return mk("w:tc", nil, tcPr, mk("w:p", nil, wordRun(text, false, "")))
}

// sectPrPageBreak 分节符段落：nextPage 分节 + 模板页面尺寸边距。
// 模板每个根域名表之后都有分节符，实现每表独占一页；封面末尾同理。
func sectPrPageBreak() *wEl {
	pPr := mk("w:pPr", nil, mk("w:sectPr", nil,
		mk("w:pgSz", mkAttrs("w:w", wordPgMarW, "w:h", wordPgMarH)),
		mk("w:pgMar", mkAttrs("w:top", wordMarTB, "w:bottom", wordMarTB, "w:left", wordMarLR, "w:right", wordMarLR))))
	return mk("w:p", nil, pPr)
}

// sectPrBody 文档级末尾 sectPr（body 直接子节点）。
func sectPrBody() *wEl {
	return mk("w:sectPr", nil,
		mk("w:pgSz", mkAttrs("w:w", wordPgMarW, "w:h", wordPgMarH)),
		mk("w:pgMar", mkAttrs("w:top", wordMarTB, "w:bottom", wordMarTB, "w:left", wordMarLR, "w:right", wordMarLR)),
	)
}

// ---------- OOXML 打包（zip → docx） ----------

// wordDocumentXML document.xml 整体：根节点声明 w 命名空间，正文元素依序展开。
func wordDocumentXML(body []any) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`)
	b.WriteString(` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">`)
	b.WriteString("<w:body>")
	enc := xml.NewEncoder(&b)
	for _, el := range body {
		if err := enc.Encode(el); err != nil {
			continue
		}
	}
	_ = enc.Flush()
	b.WriteString(`</w:body></w:document>`)
	return b.String()
}

// wordContentTypes [Content_Types].xml（声明 document.xml 与 settings.xml 的部件类型）。
func wordContentTypes() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>` +
		`</Types>`
}

// wordRels 根关系：rId1 指向 word/document.xml。
func wordRels() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="` + wordDocRelID + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`</Relationships>`
}

// wordDocumentRels document.xml 的部件关系：rId1 → settings.xml（目录域自动
// 更新用）。settings 关系挂在 document.xml 名下（word/_rels/），与根关系分属
// 两个命名空间、ID 互不冲突。
func wordDocumentRels() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>` +
		`</Relationships>`
}

// wordSettingsXML settings.xml：updateFields=true —— Word 打开文档时自动重算
// 全部域（TOC 目录条目随之生成），免手动 F9。
func wordSettingsXML() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
		`<w:updateFields w:val="true"/>` +
		`</w:settings>`
}

// packDocx zip 打包为 docx 字节流（v6.13.3 起含 settings.xml 及其关系件）。
func packDocx(doc string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, part := range []struct{ name, data string }{
		{"[Content_Types].xml", wordContentTypes()},
		{"_rels/.rels", wordRels()},
		{"word/_rels/document.xml.rels", wordDocumentRels()},
		{"word/document.xml", doc},
		{"word/settings.xml", wordSettingsXML()},
	} {
		fe, err := zw.Create(part.name)
		if err != nil {
			return nil, err
		}
		if _, err := fe.Write([]byte(part.data)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

