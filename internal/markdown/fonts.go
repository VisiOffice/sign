package markdown

import _ "embed"

// Embedded Noto Sans, Noto Serif, and Noto Sans Mono fonts (SIL OFL 1.1).
// See fonts/OFL.txt for license details.
var (
	//go:embed fonts/NotoSans-Regular.ttf
	notoSansRegular []byte
	//go:embed fonts/NotoSans-Bold.ttf
	notoSansBold []byte
	//go:embed fonts/NotoSans-Italic.ttf
	notoSansItalic []byte
	//go:embed fonts/NotoSans-BoldItalic.ttf
	notoSansBoldItalic []byte

	//go:embed fonts/NotoSerif-Regular.ttf
	notoSerifRegular []byte
	//go:embed fonts/NotoSerif-Bold.ttf
	notoSerifBold []byte
	//go:embed fonts/NotoSerif-Italic.ttf
	notoSerifItalic []byte
	//go:embed fonts/NotoSerif-BoldItalic.ttf
	notoSerifBoldItalic []byte

	//go:embed fonts/NotoSansMono-Regular.ttf
	notoMonoRegular []byte
)

type fontSet struct {
	regular    []byte
	bold       []byte
	italic     []byte
	boldItalic []byte
}

func bodyFontSet(family FontFamily) fontSet {
	if family == FontSerif {
		return fontSet{
			regular:    notoSerifRegular,
			bold:       notoSerifBold,
			italic:     notoSerifItalic,
			boldItalic: notoSerifBoldItalic,
		}
	}
	return fontSet{
		regular:    notoSansRegular,
		bold:       notoSansBold,
		italic:     notoSansItalic,
		boldItalic: notoSansBoldItalic,
	}
}
