package main

import (
	"2FA/qrreader"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"
)


func decodeSecret(secret string, logger *slog.Logger) ([]byte, error) {
	decodedSecret, err := base32.StdEncoding.DecodeString(strings.ToUpper(secret))
	if err != nil {
		logger.Error("ERROR - Decoding Secret", slog.String("Error ", err.Error()))
		return nil, err
	}
	return decodedSecret, nil
}

func getS(secret string, byteLen int, logger *slog.Logger) []byte {
	decodedSecret, _ := decodeSecret(secret, logger)
	var key []byte = decodedSecret
	var lenS int = len(key)
	if lenS > byteLen {
		sum := sha1.Sum(key)
		key = sum[:]
	}
	if lenS < byteLen {
		paddedKey := make([]byte, byteLen)
		copy(paddedKey, key)
		key = paddedKey
		logger.Info("Key after padding to 64 bytes: ", slog.Any("Key",key))
		logger.Info("No of bytes in key",slog.Int("Length of Key: ", len(key)))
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
	for i := 0; i<byteLen; i++ {
		padArray[i] = byteArray[i] ^ xorByte
			//XOR each byte in byteArray with 0x36
	}
	return padArray
}

func timeCounter(timeStep int64, startTime int64, logger *slog.Logger) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	var counterStepFloat float64 = math.Floor(float64(timeDiff) / float64(timeStep))
	logger.Info("Counter Value: ", slog.Float64("Float value of Counter:",counterStepFloat))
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

func ownHMAC(secret string, byteLen int, stepNo int64, logger *slog.Logger) []byte {
	var byteArray = getS(secret, byteLen, logger)
	//fmt.Printf("Padded key (64 bytes): %x\n", byteArray)

	var ipadArray = xorPads(byteArray, byteLen, true)
	//fmt.Printf("Key XOR ipad (0x36): %x\n", ipadArray)

	var ipadCounterArray = counterAppend(stepNo, ipadArray, logger)
//	fmt.Printf("Inner data (ipad || counter): %x\n", ipadCounterArray)
//    fmt.Printf("Inner data length: %d bytes\n", len(ipadCounterArray))

	var ipadSHA = shaHash(ipadCounterArray)
	//fmt.Printf("Inner SHA1: %x\n", ipadSHA)

	var opadArray = xorPads(byteArray, byteLen, false)
	//fmt.Printf("Key XOR opad (0x5c): %x\n", opadArray)
	var padAppend = arrayAppend(opadArray, ipadSHA, logger)
	//fmt.Printf("Outer data (opad || innerHash): %x\n", padAppend)
    //fmt.Printf("Outer data length: %d bytes\n", len(padAppend))

	var padSHA = shaHash(padAppend)
	//fmt.Printf("Final HMAC: %x\n", padSHA)

	return padSHA
}

func truncate(padSHA []byte) uint32 {
	//fmt.Printf("Full HMAC: %x\n", padSHA)
	//fmt.Printf("HMAC Length: %d bytes\n", len(padSHA))
	var lastBits byte = padSHA[len(padSHA)-1]
	var offsetBits byte = lastBits & 0x0F
	//fmt.Printf("Last byte: 0x%02x, Offset: %d\n", lastBits, offsetBits)
	//Last four bits of the last character in padSHA
	var offsetArr = padSHA[offsetBits : offsetBits+4]
	//fmt.Printf("4 bytes at offset %d: %x\n", offsetBits, offsetArr)
	//Clear highest bit (32nd bit) to get a 31-bit value
	var numOffset = binary.BigEndian.Uint32(offsetArr) & 0x7FFFFFFF
	//fmt.Printf("After clearing MSB: %d\n", numOffset)
	return numOffset
}

func digitCreation(truncated uint32, codeLen uint32) string {
    format := fmt.Sprintf("%%0%dd", codeLen) //Ensures totpCode will be codeLen digits long. If the value is less than that, then it is padded with 0s
    return fmt.Sprintf(format, truncated%uint32(math.Pow10(int(codeLen))))
}

func singleTOTPCode(secret string, byteLen int, stepNo int64, codeLen uint32, logger *slog.Logger) string {
	padSHA_current := ownHMAC(secret, byteLen, stepNo, logger)
	padSHA_truncated := truncate(padSHA_current)
	return digitCreation(padSHA_truncated, codeLen)
}

func multipleTOTPCodes(secret string, byteLen int, stepNo int64, codeLen uint32, logger *slog.Logger) []string  {
	// Multiple TOTP codes, so one before and one after
	padSHA_before := ownHMAC(secret, byteLen, stepNo-1, logger)
	padSHA_current := ownHMAC(secret, byteLen, stepNo, logger)
	padSHA_after := ownHMAC(secret, byteLen, stepNo+1, logger)
    
	var padSHA_collection [3][]byte = [3][]byte{padSHA_before, padSHA_current, padSHA_after}
	var codeDigits_collection = []string{}
	for i:=range 3 {
		padSHA_truncated := truncate(padSHA_collection[i])
		codeDigits_collection = append(codeDigits_collection, digitCreation(padSHA_truncated, codeLen))
	}
	return codeDigits_collection
}

func totpCode(logger *slog.Logger) {
	var results []qrreader.TOTPParams = qrreader.GetEntries(false, true)
	//If you want to export a function, make the function definition in the file, CAPS
	var label string
	var issuer string
	var secret string 
	var startTime int64 = 0
	var byteLen int = 64
	for i := range results {
		secret = results[i].Secret
		label = results[i].Label
		issuer = results[i].Issuer
		var codeLenStr = results[i].Digits
		if codeLenStr == "" {
			codeLenStr = "6"
		}
		codeLen64, err  := strconv.ParseUint(codeLenStr, 10, 32)
		//Returns uint64
		if err != nil {
			logger.Error("ERROR - Digit Conversion", slog.String("Error: ", err.Error()))
			return
		}
		var codeLen uint32 = uint32(codeLen64)
		var timeStepStr = results[i].Period
		if timeStepStr == "" {
			timeStepStr = "30"
		}
		timeStep, err := strconv.ParseInt(timeStepStr, 10, 64)
		logger.Info("Timestep Log: ",slog.Int64("Timestep: ", timeStep))
		var stepNo int64 = timeCounter(timeStep, startTime, logger) 
		if err != nil {
			logger.Error("ERROR - Period Conversion", slog.String("Error: ", err.Error()))
			return
		}

		fmt.Println("Label - ", label)
		fmt.Println("Issuer - ", issuer)
		fmt.Println("Your Code:", singleTOTPCode(secret, byteLen, stepNo, codeLen, logger))
		fmt.Println()

		//fmt.Println(singleTOTPCode(secret, byteLen, stepNo, codeLen, logger))
		//fmt.Println(multipleTOTPCodes(secret, byteLen, stepNo, codeLen, logger))	
	}
	//Sat 16 Aug 2025 00:00:00 BST
	//var padSHA = ownHMAC(secret, byteLen, timeStep, startTime)
	//var truncated = truncate(padSHA)
	//var digitCode = digitCreation(truncated, codeLen)
}

func main() {
	//logFile, err := os.OpenFile("app.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	//if err != nil {
	//	slog.Error("Error - Log File", slog.String("Error: ", err.Error()))
	//}
	//defer logFile.Close()
	//logger := slog.New(slog.NewTextHandler(logFile, nil))

	// Disables logging
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	totpCode(logger)
   /** Setup logging **/
}
