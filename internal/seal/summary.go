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

const maxSummaryLines = 60

// summaryPage returns a pre-sign callback that appends an A4 page with the
// given lines to the page tree, inside the seal's incremental update.
// The first line is the title.
func summaryPage(lines []string) func(*sign.SignContext) error {
	return func(c *sign.SignContext) error {
		root := c.PDFReader.Trailer().Key("Root").Key("Pages")
		rootID := root.GetPtr().GetID()
		if rootID == 0 || root.Kind() != pdf.Dict {
			return errors.New("seal: page tree root is not an indirect dictionary")
		}
		font, err := c.AddObject([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
		if err != nil {
			return err
		}
		bold, err := c.AddObject([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"))
		if err != nil {
			return err
		}
		content := summaryContent(lines)
		contents, err := c.AddObject(fmt.Appendf(nil, "<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
		if err != nil {
			return err
		}
		page, err := c.AddObject(fmt.Appendf(nil,
			"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
			rootID, font, bold, contents))
		if err != nil {
			return err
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
					if err := writeValue(&b, kids.Index(i), rootID); err != nil {
						return err
					}
					b.WriteString(" ")
				}
				fmt.Fprintf(&b, "%d 0 R]", page)
			case "Count":
				fmt.Fprintf(&b, "%d", root.Key("Count").Int64()+1)
			default:
				if err := writeValue(&b, root.Key(k), rootID); err != nil {
					return err
				}
			}
		}
		b.WriteString(" >>")
		return c.UpdateObject(rootID, b.Bytes())
	}
}

func summaryContent(lines []string) []byte {
	var wrapped []string
	for _, l := range lines {
		wrapped = append(wrapped, wrap(l, 95)...)
	}
	if len(wrapped) > maxSummaryLines {
		wrapped = append(wrapped[:maxSummaryLines-1], "...")
	}
	var b bytes.Buffer
	b.WriteString("BT /F2 15 Tf 56 780 Td 13 TL")
	for i, l := range wrapped {
		if i == 1 {
			b.WriteString(" /F1 9.5 Tf T*")
		}
		b.WriteString(" (")
		b.Write(pdfText(l))
		b.WriteString(") Tj T*")
	}
	b.WriteString(" ET")
	return b.Bytes()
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
		case '(', ')', '\\':
			out.WriteByte('\\')
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// writeValue serialises a PDF value. Values whose pointer differs from the
// containing object are written as references.
func writeValue(b *bytes.Buffer, v pdf.Value, container uint32) error {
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
			if err := writeValue(b, v.Key(k), container); err != nil {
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
			if err := writeValue(b, v.Index(i), container); err != nil {
				return err
			}
		}
		b.WriteString("]")
	default:
		return errors.New("seal: cannot serialise a direct stream in the page tree root")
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
