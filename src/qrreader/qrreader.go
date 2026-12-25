package qrreader

import (
	"fmt"
	"image"
	"net/url"
	"strings"

	"github.com/kbinani/screenshot"
	"github.com/liyue201/goqr"
)

type TOTPParams struct {
	Type            string
	Label           string
	Secret          string
	Issuer          string
	Counter         string
	Algorithm       string
	Digits          string
	Period          string
	AdvancedOptions bool
}

func takeScreenshot() (*image.RGBA, error) {
	img, err := screenshot.CaptureDisplay(0)
	if err != nil {
		return nil, fmt.Errorf("Screenshot Capture failed: %v\n", err)
	}
	return img, nil
}

func recogniseDataFromQRCode() []string {
	img, err := takeScreenshot()
	if err != nil {
		fmt.Println("Screenshot capture failed")
		return nil
	}
	qrCodes, err := goqr.Recognize(img)
	if err != nil {
		fmt.Printf("Recognise QR Code failed: %v\n", err)
		return nil
	}
	var qrCodeList []string
	for _, qrCode := range qrCodes {
		qrCodeList = append(qrCodeList, string(qrCode.Payload))
	}
	return qrCodeList

}

func parseTOTPURIfromQRCode(uri string) (*TOTPParams, error) {
	parsed, err := url.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("invalid TOTP URI")
	}
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" {
		fmt.Println("Not a valid TOTP URI")
		return nil, fmt.Errorf("Unsupported scheme: %s\n", parsed.Scheme)
	}

	var label string = strings.TrimPrefix(parsed.Path, "/")
	label = strings.TrimSpace(label)

	query := parsed.Query()
	issuer := query.Get("issuer")

	// Remove issuer prefix from label if present
	if issuer != "" && strings.HasPrefix(label, issuer+":") {
		label = strings.TrimPrefix(label, issuer+":")
	}

	// Pull values with fallbacks
	secret := query.Get("secret")
	counter := query.Get("counter")
	if counter == "0" {
		counter = ""
	}

	algorithm := query.Get("algorithm")
	if algorithm == "" {
		algorithm = "SHA1"
	}

	digits := query.Get("digits")
	if digits == "" {
		digits = "6"
	}

	period := query.Get("period")
	if period == "" {
		period = "30"
	}

	var advancedFlag bool = query.Has("algorithm") || query.Has("digits") || query.Has("period")

	return &TOTPParams{
		Type:            parsed.Host,
		Label:           label,
		Issuer:          issuer,
		Secret:          secret,
		Counter:         counter,
		Algorithm:       algorithm,
		Digits:          digits,
		Period:          period,
		AdvancedOptions: advancedFlag,
	}, nil

}

// GetEntries reads TOTP entries from QR codes visible on the screen.
func GetEntries() []TOTPParams {
	var parsedTOTPList []TOTPParams
	for _, uri := range recogniseDataFromQRCode() {
		params, err := parseTOTPURIfromQRCode(uri)
		if err != nil {
			fmt.Println("Failed to parse TOTP URI")
			continue
		}
		parsedTOTPList = append(parsedTOTPList, *params)
	}
	return parsedTOTPList
}
