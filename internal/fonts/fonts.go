// Package fonts embeds the Noto fonts (SIL Open Font License 1.1, see OFL.txt) once for
// every package that draws text into PDFs: the signing core, the certificate and the
// markdown renderer.
//
// Each function returns a fresh copy, because PDF libraries may modify the buffer they
// are given and documents are generated concurrently.
package fonts

import (
	"bytes"
	_ "embed"
)

var (
	//go:embed NotoSans-Regular.ttf
	sansRegular []byte
	//go:embed NotoSans-Bold.ttf
	sansBold []byte
	//go:embed NotoSans-Italic.ttf
	sansItalic []byte
	//go:embed NotoSans-BoldItalic.ttf
	sansBoldItalic []byte
	//go:embed NotoSerif-Regular.ttf
	serifRegular []byte
	//go:embed NotoSerif-Bold.ttf
	serifBold []byte
	//go:embed NotoSerif-Italic.ttf
	serifItalic []byte
	//go:embed NotoSerif-BoldItalic.ttf
	serifBoldItalic []byte
	//go:embed NotoSansMono-Regular.ttf
	monoRegular []byte
)

func SansRegular() []byte     { return bytes.Clone(sansRegular) }
func SansBold() []byte        { return bytes.Clone(sansBold) }
func SansItalic() []byte      { return bytes.Clone(sansItalic) }
func SansBoldItalic() []byte  { return bytes.Clone(sansBoldItalic) }
func SerifRegular() []byte    { return bytes.Clone(serifRegular) }
func SerifBold() []byte       { return bytes.Clone(serifBold) }
func SerifItalic() []byte     { return bytes.Clone(serifItalic) }
func SerifBoldItalic() []byte { return bytes.Clone(serifBoldItalic) }
func MonoRegular() []byte     { return bytes.Clone(monoRegular) }
