package certificate

import (
	"bytes"
	_ "embed"

	"github.com/go-pdf/fpdf"
)

const (
	fontSans = "NotoSans"
	fontMono = "NotoSansMono"
)

//go:embed fonts/NotoSans-Regular.ttf
var notoSansRegularTTF []byte

//go:embed fonts/NotoSans-Bold.ttf
var notoSansBoldTTF []byte

//go:embed fonts/NotoSansMono-Regular.ttf
var notoSansMonoRegularTTF []byte

func registerFonts(pdf *fpdf.Fpdf) {
	// Pass cloned slices so concurrent PDF generation never shares mutable buffers.
	pdf.AddUTF8FontFromBytes(fontSans, "", bytes.Clone(notoSansRegularTTF))
	pdf.AddUTF8FontFromBytes(fontSans, "B", bytes.Clone(notoSansBoldTTF))
	pdf.AddUTF8FontFromBytes(fontMono, "", bytes.Clone(notoSansMonoRegularTTF))
}
