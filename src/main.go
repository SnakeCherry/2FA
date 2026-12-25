package main

import (
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"strings"
	"time"
)

func decodeSecret(secret string, logger *slog.Logger) ([]byte, error) {
	encoding := base32.StdEncoding
	secret = strings.ToUpper(strings.TrimSpace(secret))
	if !strings.Contains(secret, "=") {
		encoding = encoding.WithPadding(base32.NoPadding)
	}
	decodedSecret, err := encoding.DecodeString(secret)
	if err != nil {
		logger.Error("ERROR - Decoding Secret", slog.String("Error ", err.Error()))
		return nil, err
	}
	return decodedSecret, nil
}

func getS(secret []byte, byteLen int, logger *slog.Logger) []byte {
	key := secret
	if len(key) > byteLen {
		sum := sha1.Sum(key)
		key = sum[:]
	}
	if len(key) < byteLen {
		paddedKey := make([]byte, byteLen)
		copy(paddedKey, key)
		key = paddedKey
		logger.Info("No of bytes in key", slog.Int("Length of Key: ", len(key)))
	}

	return key
}

func xorPads(byteArray []byte, byteLen int, isIpadTrue bool) []byte {
	//Arrays require constant size definition
	//This is a slice which can be dynamic
	var padArray = make([]byte, byteLen)
	var xorByte byte = 0x5c
	if isIpadTrue {
		xorByte = 0x36
	}
	for i := 0; i < byteLen; i++ {
		padArray[i] = byteArray[i] ^ xorByte
		//XOR each byte in byteArray with 0x36
	}
	return padArray
}

func timeCounter(timeStep int64, startTime int64, logger *slog.Logger) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	var counterStepFloat float64 = math.Floor(float64(timeDiff) / float64(timeStep))
	logger.Info("Counter Value: ", slog.Float64("Float value of Counter:", counterStepFloat))
	if counterStepFloat >= math.MaxInt64 || counterStepFloat <= math.MinInt64 {
		logger.Error("Counter too large", slog.Float64("Counter Value: ", counterStepFloat))
		return 0
	}
	return int64(counterStepFloat)
}

func arrayAppend(origArray []byte, appendant []byte, logger *slog.Logger) []byte {
	var size int = len(origArray) + len(appendant)
	var appendedArray = make([]byte, size)
	copy(appendedArray, origArray)
	/** Adding appendant onto the end of original array **/
	copy(appendedArray[len(origArray):], appendant)
	logger.Info("Array appended successfully")
	return appendedArray
}

func counterAppend(stepNo int64, ipadArray []byte, logger *slog.Logger) []byte {
	var counterByte = make([]byte, 8)
	binary.BigEndian.PutUint64(counterByte, uint64(stepNo))
	var counterArray = arrayAppend(ipadArray, counterByte, logger)
	return counterArray

}

func shaHash(preHashArray []byte) []byte {
	var sha = sha1.New()
	sha.Write(preHashArray)
	var hashArray = sha.Sum(nil)
	return hashArray
}

func ownHMAC(secret []byte, byteLen int, stepNo int64, logger *slog.Logger) []byte {
	var byteArray = getS(secret, byteLen, logger)

	var ipadArray = xorPads(byteArray, byteLen, true)

	var ipadCounterArray = counterAppend(stepNo, ipadArray, logger)

	var ipadSHA = shaHash(ipadCounterArray)

	var opadArray = xorPads(byteArray, byteLen, false)
	var padAppend = arrayAppend(opadArray, ipadSHA, logger)

	var padSHA = shaHash(padAppend)

	return padSHA
}

func truncate(padSHA []byte) uint32 {
	var lastBits byte = padSHA[len(padSHA)-1]
	var offsetBits byte = lastBits & 0x0F
	//Last four bits of the last character in padSHA
	var offsetArr = padSHA[offsetBits : offsetBits+4]
	//Clear highest bit (32nd bit) to get a 31-bit value
	var numOffset = binary.BigEndian.Uint32(offsetArr) & 0x7FFFFFFF
	return numOffset
}

func digitCreation(truncated uint32, codeLen uint32) string {
	format := fmt.Sprintf("%%0%dd", codeLen) //Ensures totpCode will be codeLen digits long. If the value is less than that, then it is padded with 0s
	return fmt.Sprintf(format, truncated%uint32(math.Pow10(int(codeLen))))
}

func singleTOTPCode(secret []byte, byteLen int, stepNo int64, codeLen uint32, logger *slog.Logger) string {
	padSHA_current := ownHMAC(secret, byteLen, stepNo, logger)
	padSHA_truncated := truncate(padSHA_current)
	return digitCreation(padSHA_truncated, codeLen)
}

func multipleTOTPCodes(secret []byte, byteLen int, stepNo int64, codeLen uint32, logger *slog.Logger) []string {
	// Multiple TOTP codes, so one before and one after
	padSHA_before := ownHMAC(secret, byteLen, stepNo-1, logger)
	padSHA_current := ownHMAC(secret, byteLen, stepNo, logger)
	padSHA_after := ownHMAC(secret, byteLen, stepNo+1, logger)

	var padSHA_collection [3][]byte = [3][]byte{padSHA_before, padSHA_current, padSHA_after}
	var codeDigits_collection = []string{}
	for i := range 3 {
		padSHA_truncated := truncate(padSHA_collection[i])
		codeDigits_collection = append(codeDigits_collection, digitCreation(padSHA_truncated, codeLen))
	}
	return codeDigits_collection
}

func main() {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	secret, err := readSecret(".env")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	decodedSecret, err := decodeSecret(secret, logger)
	if err != nil || len(decodedSecret) == 0 {
		fmt.Fprintln(os.Stderr, "TOTP_SECRET must be a valid, non-empty Base32 secret")
		os.Exit(1)
	}

	stepNo := timeCounter(30, 0, logger)
	fmt.Println("Your Code:", singleTOTPCode(decodedSecret, 64, stepNo, 6, logger))
}
