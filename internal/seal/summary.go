package seal

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/sign"
	"golang.org/x/text/encoding/charmap"
)

// maxSummaryLines is the number of wrapped lines on one summary page.
const maxSummaryLines = 60

// summaryPage returns a pre-sign callback that appends A4 pages with the
// given lines to the page tree, inside the seal's incremental update. The
// first line is the title; long text continues on further pages.
func summaryPage(lines []string, drawings map[int][][][]int) func(*sign.SignContext) error {
	return func(c *sign.SignContext) error {
		root := c.PDFReader.Trailer().Key("Root").Key("Pages")
		rootID := root.GetPtr().GetID()
		if rootID == 0 || root.Kind() != pdf.Dict {
			return errors.New("seal: page tree root is not an indirect dictionary")
		}
		add := func(obj []byte) (uint32, error) {
			id, err := c.AddObject(obj)
			if err != nil {
				return 0, fmt.Errorf("seal: add object: %w", err)
			}
			return id, nil
		}
		font, err := add([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
		if err != nil {
			return err
		}
		bold, err := add([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"))
		if err != nil {
			return err
		}
		var pages []uint32
		for _, content := range summaryContents(lines, drawings) {
			contents, cerr := add(fmt.Appendf(nil, "<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
			if cerr != nil {
				return cerr
			}
			page, perr := add(fmt.Appendf(nil,
				"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
				rootID, font, bold, contents))
			if perr != nil {
				return perr
			}
			pages = append(pages, page)
		}

		var b bytes.Buffer
		b.WriteString("<<")
		for _, k := range root.Keys() {
			b.WriteString(" /" + escapeName(k) + " ")
			switch k {
			case "Kids":
				b.WriteString("[")
				kids := root.Key("Kids")
				for i := 0; i < kids.Len(); i++ {
					kid := kids.Index(i)
					if werr := writeValue(&b, &kid, rootID); werr != nil {
						return werr
					}
					b.WriteString(" ")
				}
				for _, page := range pages {
					fmt.Fprintf(&b, "%d 0 R ", page)
				}
				b.WriteString("]")
			case "Count":
				fmt.Fprintf(&b, "%d", root.Key("Count").Int64()+int64(len(pages)))
			default:
				val := root.Key(k)
				if werr := writeValue(&b, &val, rootID); werr != nil {
					return werr
				}
			}
		}
		b.WriteString(" >>")
		if err = c.UpdateObject(rootID, b.Bytes()); err != nil {
			return fmt.Errorf("seal: update page tree: %w", err)
		}
		return nil
	}
}

func summaryContents(lines []string, drawings map[int][][][]int) [][]byte {
	var pages [][]byte
	var b bytes.Buffer
	row := 0
	flush := func() {
		pages = append(pages, b.Bytes())
		b = bytes.Buffer{}
		row = 0
	}
	for i, line := range lines {
		var wrapped []string
		for _, part := range strings.Split(line, "\n") {
			wrapped = append(wrapped, wrap(part, 95)...)
		}
		drawing := drawings[i]
		valid := len(drawing) > 0
		rows := len(wrapped)
		if valid {
			rows += 6
		}
		if row > 0 && row+rows > maxSummaryLines {
			flush()
		}
		for j, text := range wrapped {
			if row == maxSummaryLines {
				flush()
			}
			font := "/F1 9.5"
			if i == 0 && j == 0 {
				font = "/F2 15"
			}
			fmt.Fprintf(&b, "BT %s Tf 56 %d Td (%s) Tj ET\n", font, 780-row*13, pdfText(text))
			row++
			if i == 0 && j == 0 {
				row++
			}
		}
		if !valid {
			continue
		}
		if row+6 > maxSummaryLines {
			flush()
		}
		fmt.Fprintf(&b, "q 0.25 0 0 -0.25 56 %d cm ", 780-row*13)
		drawMark(&b, drawing)
		row += 6
	}
	if row > 0 {
		flush()
	}
	return pages
}

func wrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var out []string
	line := words[0]
	for _, w := range words[1:] {
		if len([]rune(line))+1+len([]rune(w)) > width {
			out = append(out, line)
			line = w
			continue
		}
		line += " " + w
	}
	return append(out, line)
}

func pdfText(s string) []byte {
	enc, err := charmap.Windows1252.NewEncoder().String(s)
	if err != nil {
		var b strings.Builder
		for _, r := range s {
			if e, ok := charmap.Windows1252.EncodeRune(r); ok {
				b.WriteByte(e)
			} else {
				b.WriteByte('?')
			}
		}
		enc = b.String()
	}
	var out bytes.Buffer
	for i := 0; i < len(enc); i++ {
		switch c := enc[i]; c {
		case '(', ')', '\\', '[':
			out.WriteByte('\\')
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// writeValue serializes a PDF value. Values whose pointer differs from the
// containing object are written as references.
func writeValue(b *bytes.Buffer, v *pdf.Value, container uint32) error {
	if p := v.GetPtr(); p.GetID() > 0 && p.GetID() != container {
		fmt.Fprintf(b, "%d %d R", p.GetID(), p.GetGen())
		return nil
	}
	switch v.Kind() {
	case pdf.Null:
		b.WriteString("null")
	case pdf.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case pdf.Integer:
		b.WriteString(strconv.FormatInt(v.Int64(), 10))
	case pdf.Real:
		b.WriteString(strconv.FormatFloat(v.Float64(), 'f', -1, 64))
	case pdf.String:
		b.WriteString("<" + hex.EncodeToString([]byte(v.RawString())) + ">")
	case pdf.Name:
		b.WriteString("/" + escapeName(v.Name()))
	case pdf.Dict:
		b.WriteString("<<")
		for _, k := range v.Keys() {
			b.WriteString(" /" + escapeName(k) + " ")
			val := v.Key(k)
			if err := writeValue(b, &val, container); err != nil {
				return err
			}
		}
		b.WriteString(" >>")
	case pdf.Array:
		b.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				b.WriteString(" ")
			}
			el := v.Index(i)
			if err := writeValue(b, &el, container); err != nil {
				return err
			}
		}
		b.WriteString("]")
	default:
		return errors.New("seal: cannot serialize a direct stream in the page tree root")
	}
	return nil
}

func escapeName(n string) string {
	var b strings.Builder
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c < 0x21 || c > 0x7e || strings.IndexByte("#()<>[]{}/%", c) >= 0 {
			fmt.Fprintf(&b, "#%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func drawMark(b *bytes.Buffer, drawing [][][]int) {
	b.WriteString("0.08 0.17 0.31 RG 3 w 1 J 1 j\n")
	for _, stroke := range drawing {
		fmt.Fprintf(b, "%d %d m ", stroke[0][0], stroke[0][1])
		for _, p := range stroke {
			fmt.Fprintf(b, "%d %d l ", p[0], p[1])
		}
		b.WriteString("S\n")
	}
	b.WriteString("Q\n")
}
