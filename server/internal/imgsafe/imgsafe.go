// Package imgsafe turns an untrusted uploaded image into a small, clean PNG.
//
// The original bytes are never stored or served. The pipeline:
//  1. size cap (done by the caller with a limited reader);
//  2. real type by magic bytes, ignoring the client's file name and Content-Type;
//  3. header-only decode to check dimensions BEFORE allocating pixels (decompression bombs);
//  4. full decode with Go's memory-safe decoders (no C libraries);
//  5. centre crop and downscale;
//  6. re-encode as PNG: EXIF, GPS, ICC profiles, comments and any appended
//     payload (polyglots) are gone, because only pixels survive.
package imgsafe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
)

const (
	MaxBytes  = 5 << 20 // 5 MiB upload
	MaxSide   = 4096    // per dimension
	MaxPixels = 16_000_000
)

var (
	ErrType  = errors.New("formato não suportado: use PNG, JPEG ou GIF")
	ErrSize  = errors.New("imagem grande demais (máximo 4096×4096)")
	ErrSmall = errors.New("imagem pequena demais (mínimo 32×32)")
	ErrBad   = errors.New("arquivo de imagem inválido ou corrompido")
)

// Avatar validates data and returns a size×size PNG and its content hash.
func Avatar(data []byte, size int) ([]byte, string, error) {
	var decodeCfg func([]byte) (image.Config, error)
	var decode func([]byte) (image.Image, error)
	switch http.DetectContentType(data) {
	case "image/png":
		decodeCfg = func(b []byte) (image.Config, error) { return png.DecodeConfig(bytes.NewReader(b)) }
		decode = func(b []byte) (image.Image, error) { return png.Decode(bytes.NewReader(b)) }
	case "image/jpeg":
		decodeCfg = func(b []byte) (image.Config, error) { return jpeg.DecodeConfig(bytes.NewReader(b)) }
		decode = func(b []byte) (image.Image, error) { return jpeg.Decode(bytes.NewReader(b)) }
	case "image/gif":
		decodeCfg = func(b []byte) (image.Config, error) { return gif.DecodeConfig(bytes.NewReader(b)) }
		// First frame only: animated avatars could hide flashing content.
		decode = func(b []byte) (image.Image, error) { return gif.Decode(bytes.NewReader(b)) }
	default:
		return nil, "", ErrType
	}
	cfg, err := decodeCfg(data)
	if err != nil {
		return nil, "", ErrBad
	}
	if cfg.Width > MaxSide || cfg.Height > MaxSide || cfg.Width*cfg.Height > MaxPixels {
		return nil, "", ErrSize
	}
	if cfg.Width < 32 || cfg.Height < 32 {
		return nil, "", ErrSmall
	}
	src, err := decode(data)
	if err != nil {
		return nil, "", ErrBad
	}
	out := resizeSquare(src, size)
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, out); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])[:20], nil
}

// resizeSquare centre-crops src to a square and downsamples it to size×size
// with an area-average (box) filter, which avoids aliasing on large shrinks.
func resizeSquare(src image.Image, size int) *image.NRGBA {
	b := src.Bounds()
	side := b.Dx()
	if b.Dy() < side {
		side = b.Dy()
	}
	x0 := b.Min.X + (b.Dx()-side)/2
	y0 := b.Min.Y + (b.Dy()-side)/2
	if side < size {
		size = side
	}
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	scale := float64(side) / float64(size)
	for dy := 0; dy < size; dy++ {
		sy0 := int(float64(dy) * scale)
		sy1 := int(float64(dy+1) * scale)
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		for dx := 0; dx < size; dx++ {
			sx0 := int(float64(dx) * scale)
			sx1 := int(float64(dx+1) * scale)
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			var r, g, bl, a, n uint64
			for sy := sy0; sy < sy1; sy++ {
				for sx := sx0; sx < sx1; sx++ {
					c := color.NRGBAModel.Convert(src.At(x0+sx, y0+sy)).(color.NRGBA)
					r += uint64(c.R)
					g += uint64(c.G)
					bl += uint64(c.B)
					a += uint64(c.A)
					n++
				}
			}
			dst.SetNRGBA(dx, dy, color.NRGBA{uint8(r / n), uint8(g / n), uint8(bl / n), uint8(a / n)})
		}
	}
	return dst
}
