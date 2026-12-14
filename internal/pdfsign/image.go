package pdfsign

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	_ "image/png"
)

type signatureImage struct {
	id    ref
	w, h  float64
	alpha bool
}

func embedImage(r *revision, format, payload string) (signatureImage, bool) {
	const maxBytes = 16 << 20
	const maxPixels = 4096 * 4096
	if len(payload) > base64.StdEncoding.EncodedLen(maxBytes) {
		return signatureImage{}, false
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(data) > maxBytes {
		return signatureImage{}, false
	}
	cfg, detected, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || detected != format || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxPixels/cfg.Height {
		return signatureImage{}, false
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return signatureImage{}, false
	}
	meta := dict{"Type": name("XObject"), "Subtype": name("Image"), "Width": integer(cfg.Width), "Height": integer(cfg.Height),
		"ColorSpace": name("DeviceRGB"), "BitsPerComponent": integer(8)}
	im := signatureImage{w: float64(cfg.Width), h: float64(cfg.Height)}
	if format == "jpeg" && cfg.ColorModel != color.CMYKModel {
		if cfg.ColorModel == color.GrayModel {
			meta["ColorSpace"] = name("DeviceGray")
		}
		meta["Filter"] = name("DCTDecode")
		im.id = r.stream(meta, data, false)
		return im, true
	}
	pixels := cfg.Width * cfg.Height
	rgb := make([]byte, 0, pixels*3)
	var alpha []byte
	for y := range cfg.Height {
		for x := range cfg.Width {
			px := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
			if px.A != 255 && alpha == nil {
				alpha = bytes.Repeat([]byte{255}, pixels)
			}
			if alpha != nil {
				alpha[y*cfg.Width+x] = px.A
			}
			rgb = append(rgb, px.R, px.G, px.B)
		}
	}
	if alpha != nil {
		mask := meta.Clone().(dict)
		mask["ColorSpace"] = name("DeviceGray")
		meta["SMask"] = r.stream(mask, alpha, true)
		im.alpha = true
	}
	im.id = r.stream(meta, rgb, true)
	return im, true
}

func (im signatureImage) draw(d *document, p *page, b rect) error {
	key, ok := p.images[im.id]
	if !ok {
		var err error
		key, err = p.resource(d, "XObject", "VSIm", im.id)
		if err != nil {
			return err
		}
		p.images[im.id] = key
	}
	scale := min(b.w/im.w, b.h/im.h)
	w, h := im.w*scale, im.h*scale
	fmt.Fprintf(&p.ops, "q %s 0 0 %s %s %s cm /%s Do Q\n", num(w), num(h), num(b.x+(b.w-w)/2), num(b.y+(b.h-h)/2), key)
	return nil
}
