package certificate

import (
	"github.com/VisiOffice/sign/internal/fonts"
	"github.com/go-pdf/fpdf"
)

const (
	fontSans = "NotoSans"
	fontMono = "NotoSansMono"
)

func registerFonts(pdf *fpdf.Fpdf) {
	pdf.AddUTF8FontFromBytes(fontSans, "", fonts.SansRegular())
	pdf.AddUTF8FontFromBytes(fontSans, "B", fonts.SansBold())
	pdf.AddUTF8FontFromBytes(fontMono, "", fonts.MonoRegular())
}
