package seal

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/sign"
)

// Field carries only validated strokes because the seal must never accept caller-supplied PDF commands.
type Field struct {
	Page, X, Y, Width, Height int
	Drawing                   [][][]int
}

func inherited(page *pdf.Value, key string) pdf.Value {
	v := *page
	for depth := 0; depth < 100 && !v.IsNull(); depth++ {
		if value := v.Key(key); !value.IsNull() {
			return value
		}
		v = v.Key("Parent")
	}
	return pdf.Value{}
}

func pageTransform(page *pdf.Value) (matrix string, width, height float64, err error) {
	media := inherited(page, "MediaBox")
	x, y := media.Index(0).Float64(), media.Index(1).Float64()
	right, top := media.Index(2).Float64(), media.Index(3).Float64()
	if crop := inherited(page, "CropBox"); crop.Len() == 4 {
		x, y = math.Max(x, crop.Index(0).Float64()), math.Max(y, crop.Index(1).Float64())
		right, top = math.Min(right, crop.Index(2).Float64()), math.Min(top, crop.Index(3).Float64())
	}
	w, h := right-x, top-y
	if !(w > 0 && h > 0 && w < 1e7 && h < 1e7) {
		return "", 0, 0, errors.New("seal: invalid page bounds")
	}
	switch (inherited(page, "Rotate").Int64()%360 + 360) % 360 {
	case 0:
		return fmt.Sprintf("1 0 0 -1 %f %f cm", x, top), w, h, nil
	case 90:
		return fmt.Sprintf("0 1 1 0 %f %f cm", x, y), h, w, nil
	case 180:
		return fmt.Sprintf("-1 0 0 1 %f %f cm", right, y), w, h, nil
	case 270:
		return fmt.Sprintf("0 -1 -1 0 %f %f cm", right, top), h, w, nil
	default:
		return "", 0, 0, errors.New("seal: invalid page rotation")
	}
}

func placeFields(c *sign.SignContext, fields []Field) error {
	byPage := map[int][]Field{}
	for _, f := range fields {
		byPage[f.Page] = append(byPage[f.Page], f)
	}
	seen := map[uint32]bool{}
	for number, group := range byPage {
		page := c.PDFReader.Page(number).V
		id := page.GetPtr().GetID()
		if id == 0 || page.GetPtr().GetGen() != 0 || seen[id] {
			return errors.New("seal: cannot update signature page")
		}
		seen[id] = true
		transform, w, h, err := pageTransform(&page)
		if err != nil {
			return err
		}
		var overlay bytes.Buffer
		fmt.Fprintf(&overlay, "\nQ\nq %s\n", transform)
		for _, f := range group {
			width, height := w*float64(f.Width)/10000, h*float64(f.Height)/10000
			scale := math.Min(width/724, height/220)
			x := w*float64(f.X)/10000 + (width-scale*720)/2
			y := h*float64(f.Y)/10000 + (height-scale*216)/2
			fmt.Fprintf(&overlay, "q %.9f 0 0 %.9f %f %f cm ", scale, scale, x, y)
			drawMark(&overlay, f.Drawing)
		}
		overlay.WriteString("Q\n")
		if overlayErr := appendOverlay(c, &page, overlay.Bytes()); overlayErr != nil {
			return overlayErr
		}
	}
	return nil
}

func appendOverlay(c *sign.SignContext, page *pdf.Value, overlay []byte) error {
	stream := func(data []byte) (uint32, error) {
		return c.AddObject(fmt.Appendf(nil, "<< /Length %d >>\nstream\n%s\nendstream", len(data), data))
	}
	before, err := stream([]byte("q\n"))
	if err != nil {
		return err
	}
	after, err := stream(overlay)
	if err != nil {
		return err
	}
	id := page.GetPtr().GetID()
	var b bytes.Buffer
	b.WriteString("<<")
	for _, key := range page.Keys() {
		if key == "Contents" {
			continue
		}
		b.WriteString(" /" + escapeName(key) + " ")
		val := page.Key(key)
		if writeErr := writeValue(&b, &val, id); writeErr != nil {
			return writeErr
		}
	}
	fmt.Fprintf(&b, " /Contents [%d 0 R ", before)
	contents := page.Key("Contents")
	if contents.Kind() == pdf.Array {
		for i := 0; i < contents.Len(); i++ {
			val := contents.Index(i)
			if writeErr := writeValue(&b, &val, id); writeErr != nil {
				return writeErr
			}
			b.WriteByte(' ')
		}
	} else if !contents.IsNull() {
		if writeErr := writeValue(&b, &contents, id); writeErr != nil {
			return writeErr
		}
		b.WriteByte(' ')
	}
	fmt.Fprintf(&b, "%d 0 R] >>", after)
	if updateErr := c.UpdateObject(id, b.Bytes()); updateErr != nil {
		return fmt.Errorf("update signature page: %w", updateErr)
	}
	return nil
}
