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
	"encoding/base64"
	"encoding/xml"
	"fmt"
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
	wordGridCover = []int{1775, 5772}
)

// wordDocRelID document.xml 在根关系中的 ID。
const wordDocRelID = "rId1"

// wordLogoRelID 封面 Logo 图片在 document.xml.rels 中的关系 ID（v6.17.0；
// settings=rId1、styles=rId2，图片取下一个空闲号）。
const wordLogoRelID = "rId3"

// decodeLogoDataURL 解析设置 report_logo（仅支持 "data:image/png;base64," 前缀），
// 校验 PNG 魔数与体积上限（512KB），返回 PNG 字节。非法输入返回 (nil, false)。
func decodeLogoDataURL(s string) ([]byte, bool) {
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(s, prefix) {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
		return nil, false
	}
	if len(raw) < 8 || raw[0] != 0x89 || raw[1] != 'P' || raw[2] != 'N' || raw[3] != 'G' {
		return nil, false
	}
	return raw, true
}

// pngSize 从 PNG IHDR 读像素宽高（字节 16..23 大端）；异常返回 (0,0)。
func pngSize(b []byte) (int, int) {
	if len(b) < 24 || b[0] != 0x89 || b[1] != 'P' || b[2] != 'N' || b[3] != 'G' {
		return 0, 0
	}
	w := int(b[16])<<24 | int(b[17])<<16 | int(b[18])<<8 | int(b[19])
	h := int(b[20])<<24 | int(b[21])<<16 | int(b[22])<<8 | int(b[23])
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return 0, 0
	}
	return w, h
}

// logoPara 封面 Logo 段落（居中内嵌图片，宽 ≤9.5cm 等比缩放；v6.17.0）。
// 全部经 mk 树构造（命名空间属性就地声明，无 raw XML 注入面）。
func logoPara(png []byte) *wEl {
	const emuPerPx = 9525
	w, h := pngSize(png)
	if w <= 0 || h <= 0 {
		return nil
	}
	cx, cy := w*emuPerPx, h*emuPerPx
	if cx > 3600000 {
		cy = cy * 3600000 / cx
		cx = 3600000
	}
	nsA := "http://schemas.openxmlformats.org/drawingml/2006/main"
	nsPic := "http://schemas.openxmlformats.org/drawingml/2006/picture"
	nsWP := "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
	px := mk("w:p", nil,
		mk("w:pPr", nil, mk("w:jc", mkAttrs("w:val", "center"))),
		mk("w:r", nil,
			mk("w:drawing",
				mkAttrs("xmlns:r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"),
				mk("wp:inline", mkAttrs("xmlns:wp", nsWP, "distT", "0", "distB", "0", "distL", "0", "distR", "0"),
					mk("wp:extent", mkAttrs("cx", fmt.Sprint(cx), "cy", fmt.Sprint(cy))),
					mk("wp:docPr", mkAttrs("id", "1", "name", "logo")),
					mk("wp:graphic", mkAttrs("xmlns:a", nsA),
						mk("a:graphicData", mkAttrs("uri", nsPic),
							mk("pic:pic", mkAttrs("xmlns:pic", nsPic),
								mk("pic:nvPicPr", nil,
									mk("pic:cNvPr", mkAttrs("id", "1", "name", "logo")),
									mk("pic:cNvPicPr", nil)),
								mk("pic:blipFill", nil,
									mk("a:blip", mkAttrs("r:embed", wordLogoRelID)),
									mk("a:stretch", nil, mk("a:fillRect", nil))),
								mk("pic:spPr", nil,
									mk("a:xfrm", nil,
										mk("a:off", mkAttrs("x", "0", "y", "0")),
										mk("a:ext", mkAttrs("cx", fmt.Sprint(cx), "cy", fmt.Sprint(cy)))),
									mk("a:prstGeom", mkAttrs("prst", "rect"), mk("a:avLst", nil))))))))))
	return px
}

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

// paraWithStyle 命名样式标题段落（v6.14）：标题字号由 styles.xml 的样式定义承载
//（styleId 2=22pt 加粗章标题 / 3=黑体 16pt 加粗节标题 / 4=16pt 加粗子节标题），
// 段落内联 spacing line=240 与用户模板一致；不内联 outlineLvl（样式已含，目录域照常识别）。
func paraWithStyle(style, text string) *wEl {
	ppr := mk("w:pPr", nil,
		mk("w:pStyle", mkAttrs("w:val", style)),
		mk("w:bidi", mkAttrs("w:val", "0")),
		mk("w:spacing", mkAttrs("w:line", "240", "w:lineRule", "auto")))
	return mk("w:p", nil, ppr, wordRun(text, false, ""))
}

// paraH2 章标题（模板样式 2：22pt 加粗）。
func paraH2(text string) *wEl {
	return paraWithStyle("2", text)
}

// paraH3 节标题（模板样式 3：黑体 16pt 加粗）。
func paraH3(text string) *wEl {
	return paraWithStyle("3", text)
}

// paraH4 子节标题（模板样式 4，v6.14 新增：6.N.M 根域名清单小节用）。
func paraH4(text string) *wEl {
	return paraWithStyle("4", text)
}

// paraH2PB 章标题 + 前置分页符（v6.14 对齐用户模板：章从新页开始，
// 分页符作为段内 run 前置——与用户文档的 <w:br w:type="page"/> 形态一致）。
func paraH2PB(text string) *wEl {
	ppr := mk("w:pPr", nil,
		mk("w:pStyle", mkAttrs("w:val", "2")),
		mk("w:bidi", mkAttrs("w:val", "0")),
		mk("w:spacing", mkAttrs("w:line", "240", "w:lineRule", "auto")))
	return mk("w:p", nil, ppr,
		mk("w:r", nil, mk("w:br", mkAttrs("w:type", "page"))),
		wordRun(text, false, ""))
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
	// v6.14：封面字段表按用户模板用 16pt（sz=32）——此前继承默认 10.5pt，字号不一致。
	return mk("w:tc", nil, tcPr, wordPara("center", wordRun(text, false, "32")))
}

// sectPrPageBreak 分节符段落：nextPage 分节 + 模板页面尺寸边距。
// 模板每个根域名表之后都有分节符，实现每表独占一页；封面末尾同理。
func sectPrPageBreak() *wEl {
	pPr := mk("w:pPr", nil, mk("w:sectPr", nil,
		mk("w:pgSz", mkAttrs("w:w", wordPgMarW, "w:h", wordPgMarH)),
		mk("w:pgMar", mkAttrs("w:top", wordMarTB, "w:bottom", wordMarTB, "w:left", wordMarLR, "w:right", wordMarLR))))
	return mk("w:p", nil, pPr)
}

// sectPrCover 封面分节符（v6.14）：在封面分节的 sectPr 上加 vAlign=center——
// 整节内容在页面**垂直居中**（用户模板首页表格「上下的居中」由此实现）。
// 仅封面分节使用；正文分节（目录/章节）不带 vAlign。
func sectPrCover() *wEl {
	pPr := mk("w:pPr", nil, mk("w:sectPr", nil,
		mk("w:pgSz", mkAttrs("w:w", wordPgMarW, "w:h", wordPgMarH)),
		mk("w:pgMar", mkAttrs("w:top", wordMarTB, "w:bottom", wordMarTB, "w:left", wordMarLR, "w:right", wordMarLR)),
		mk("w:vAlign", mkAttrs("w:val", "center"))))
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
func wordContentTypes(logo bool) string {
	png := ""
	if logo {
		// v6.17.0: png default only declared when the cover logo part exists
		png = `<Default Extension="png" ContentType="image/png"/>`
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		png +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
		<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>` +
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
func wordDocumentRels(logo bool) string {
	img := ""
	if logo {
		// v6.17.0: cover logo relationship (next free rId; settings=rId1, styles=rId2)
		img = `
		<Relationship Id="` + wordLogoRelID + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/>`
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>
		<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
		img +
		`</Relationships>`
}

// wordStylesXML 样式表（v6.14 与用户模板《资产测绘报告》对齐）：
// Normal 10.5pt 宋体；heading1 22pt 加粗（章）；heading2 黑体 16pt 加粗（节）；
// heading3 16pt 加粗（子节）；toc 1/2 目录条目缩进。样式承载标题字号——
// 此前缺 styles.xml 导致标题回退 Word 内置默认（用户反馈「标题大小没改」的根源）。
func wordStylesXML() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:asciiTheme="minorHAnsi" w:hAnsiTheme="minorHAnsi" w:eastAsiaTheme="minorEastAsia" w:cstheme="minorBidi"/></w:rPr></w:rPrDefault><w:pPrDefault/></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="1"><w:name w:val="Normal"/><w:qFormat/><w:uiPriority w:val="0"/><w:pPr><w:widowControl w:val="0"/><w:jc w:val="both"/></w:pPr><w:rPr><w:sz w:val="21"/><w:szCs w:val="22"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="2"><w:name w:val="heading 1"/><w:basedOn w:val="1"/><w:next w:val="1"/><w:qFormat/><w:uiPriority w:val="0"/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="340" w:beforeAutospacing="0" w:after="330" w:afterAutospacing="0" w:line="576" w:lineRule="auto"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:kern w:val="44"/><w:sz w:val="44"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="3"><w:name w:val="heading 2"/><w:basedOn w:val="1"/><w:next w:val="1"/><w:qFormat/><w:uiPriority w:val="0"/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="260" w:beforeAutospacing="0" w:after="260" w:afterAutospacing="0" w:line="413" w:lineRule="auto"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:eastAsia="黑体"/><w:b/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="4"><w:name w:val="heading 3"/><w:basedOn w:val="1"/><w:next w:val="1"/><w:qFormat/><w:uiPriority w:val="0"/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="260" w:beforeAutospacing="0" w:after="260" w:afterAutospacing="0" w:line="413" w:lineRule="auto"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="5"><w:name w:val="toc 1"/><w:basedOn w:val="1"/><w:next w:val="1"/><w:uiPriority w:val="0"/></w:style><w:style w:type="paragraph" w:styleId="6"><w:name w:val="toc 2"/><w:basedOn w:val="1"/><w:next w:val="1"/><w:uiPriority w:val="0"/><w:pPr><w:ind w:left="420" w:leftChars="200"/></w:pPr></w:style></w:styles>`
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
// v6.17.0: logo 非空时额外打包 word/media/image1.png + png Content-Type + 图片关系；
// logo 为空时部件表与旧版完全一致（字节级兼容）。
func packDocx(doc string, logo []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	parts := []struct{ name, data string }{
		{"[Content_Types].xml", wordContentTypes(len(logo) > 0)},
		{"_rels/.rels", wordRels()},
		{"word/_rels/document.xml.rels", wordDocumentRels(len(logo) > 0)},
		{"word/document.xml", doc},
		{"word/settings.xml", wordSettingsXML()},
		{"word/styles.xml", wordStylesXML()},
	}
	if len(logo) > 0 {
		parts = append(parts, struct{ name, data string }{"word/media/image1.png", string(logo)})
	}
	for _, part := range parts {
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

