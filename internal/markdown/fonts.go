package markdown

import "github.com/VisiOffice/sign/internal/fonts"

type fontSet struct {
	regular    []byte
	bold       []byte
	italic     []byte
	boldItalic []byte
}

func bodyFontSet(family FontFamily) fontSet {
	if family == FontSerif {
		return fontSet{
			regular:    fonts.SerifRegular(),
			bold:       fonts.SerifBold(),
			italic:     fonts.SerifItalic(),
			boldItalic: fonts.SerifBoldItalic(),
		}
	}
	return fontSet{
		regular:    fonts.SansRegular(),
		bold:       fonts.SansBold(),
		italic:     fonts.SansItalic(),
		boldItalic: fonts.SansBoldItalic(),
	}
}
