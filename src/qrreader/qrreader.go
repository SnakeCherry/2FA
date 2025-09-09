package qrreader

import (
	"bufio"
	"fmt"
	"image"
	"net/url"
	"os"
	"strings"

	"github.com/kbinani/screenshot"
	"github.com/liyue201/goqr"
	"path/filepath"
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
	qrCodes, err := goqr.Recognize(img)
	if err != nil {
		fmt.Printf("Recognise QR Code failed: %v\n", err)
		return nil
	}
	var qrCodeList []string
	for _, qrCode := range qrCodes {
		fmt.Printf("QR Code Text: %s\n", qrCode.Payload)
		qrCodeList = append(qrCodeList, string(qrCode.Payload))
	}
	return qrCodeList

}

func readTOTPTextFile(filepath string) []string {
	var uriList []string
	file, err := os.Open(filepath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		return nil
	}
	defer file.Close()
	var scanner *bufio.Scanner = bufio.NewScanner(file)
	for scanner.Scan() {
		var potentialUriString string = scanner.Text()
		if strings.HasPrefix(potentialUriString, "otpauth") {
			uriList = append(uriList, potentialUriString)
			fmt.Println("Starts with otpauth:// in line")
			break
		} else if strings.Contains(potentialUriString, "otpauth") {
			uriList = append(uriList, potentialUriString)
			fmt.Println("Contains otpauth somwehere in the line")
		}

	}
	if err := scanner.Err(); err != nil {
		fmt.Println("Scanner error:", err)
	}

	return uriList
}

func parseTOTPURIfromQRCode(uri string) (*TOTPParams, error) {
	parsed, err := url.Parse(uri)
	if err != nil {
		fmt.Printf("Parse from URI failed: %s\n", err)
		return nil, err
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

	//Structure:
	//otpauth://totp/Service%20Name...?period=30%digits=6&algorithm=SHA1&secret=jadipsjdipad&issuer=Service%20Name
}

func readFileRelativeToBinary(filename string) string {
	executablePath, err := os.Executable()
	if err != nil {
		fmt.Printf("Failed to get Executable Path: %v\n", err)
		return ""
	}
	var execuatbleDirectory string = filepath.Dir(executablePath)
	var fullPath string = filepath.Join(execuatbleDirectory, filename)
	return fullPath
}

//otpauth://totp/Service%20Name:test@example.com?secret=CLAH6OEOV52XVYTKHGKBERP42IUZHY4D&issuer=Example%20Service

func GetEntries(screenFlag bool, fileFlag bool) []TOTPParams {
	var uriList []string
	var filepath string = readFileRelativeToBinary("test_docs/real.txt")
	if screenFlag {
		uriList = recogniseDataFromQRCode()
	}
	if fileFlag {
		uriList = readTOTPTextFile(filepath)
	}
	var parsedTOTPList []TOTPParams
	for i := range len(uriList) {
		totpParams, err := parseTOTPURIfromQRCode(uriList[i])
		if err != nil {
			fmt.Printf("Failed to parse TOTP URI: %v\n", err)
		}
		parsedTOTPList = append(parsedTOTPList, *totpParams)
	}
	return parsedTOTPList

}
