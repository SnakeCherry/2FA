package main

import (
	"2FA/qrreader"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"time"
	"encoding/base32"
	"strings"
)

func decodeSecret(secret string) ([]byte, error) {
	decodedSecret, err := base32.StdEncoding.DecodeString(strings.ToUpper(secret))
	if err != nil {
		fmt.Println("Issue decoding secret: ", err)
		return nil, err
	}
	return decodedSecret, nil
}

func getS(secret string, byteLen int) []byte {
	decodedSecret, _ := decodeSecret(secret)
	var key []byte = decodedSecret
	var lenS int = len(key)
	var byteArray = make([]byte, byteLen)
	if lenS > 64 {
		sum := sha1.Sum(key)
		key = sum[:]
	}
	if lenS < 64 {
		padding := make([]byte, 64 - lenS)
		key = append(key, padding...)
		lenS = len(key)
	}
	copy(byteArray, key)
	
	
	return byteArray
}

func xorPads(byteArray []byte, byteLen int, isIpadTrue bool) []byte {
	//Arrays require constant size definition
	//This is a slice which can be dynamic
	var padArray = make([]byte, byteLen)
	if isIpadTrue == true {
		for i := 0; i<byteLen; i++ {
			padArray[i] = byteArray[i] ^ 0x36
			//XOR each byte in byteArray with 0x36
		}
	} else {
		for i := 0; i<byteLen; i++ {
			padArray[i] = byteArray[i] ^ 0x5c
			//XOR each byte in byteArray with 0x36
		}
	}
	return padArray
}

func timeCounter(timeStep int64, startTime int64) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	var counterStepFloat float64 = math.Floor(float64(timeDiff) / float64(timeStep))
	fmt.Println("Counter Value:", counterStepFloat)
	if counterStepFloat >= math.MaxInt64 || counterStepFloat <= math.MinInt64 {
		fmt.Println("Counter far too large - most likely an error")
		return 0
	}
	var stepNo int64 = int64(counterStepFloat)
	return stepNo
}

func arrayAppend(appendant []byte, origArray []byte) []byte {
	var size int = len(origArray) + len(appendant)
	var appendedArray = make([]byte, size)
	copy(appendedArray, origArray)
	for i := len(origArray); i < size; i++ {
		appendedArray[i] = appendant[i-len(origArray)]
	}
	return appendedArray
}

func counterAppend(stepNo int64, ipadArray []byte) []byte {
	var counterByte = make([]byte, 8)
	binary.BigEndian.PutUint64(counterByte, uint64(stepNo))
	var counterArray = arrayAppend(ipadArray, counterByte)
	return counterArray

}

func shaHash(preHashArray []byte) []byte {
	var sha = sha1.New()
	sha.Write(preHashArray)
	var hashArray = sha.Sum(nil)
	return hashArray
}

func ownHMAC(secret string, byteLen int, stepNo int64) []byte {
	var byteArray = getS(secret, byteLen)
	var ipadArray = xorPads(byteArray, byteLen, true)
	var ipadCounterArray = counterAppend(stepNo, ipadArray)
	var ipadSHA = shaHash(ipadCounterArray)

	var opadArray = xorPads(byteArray, byteLen, false)
	var padAppend = arrayAppend(opadArray, ipadSHA)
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

func multipleTOTPCodes(secret string, byteLen int, stepNo int64, codeLen uint32) []string  {
	// Multiple TOTP codes, so one before and one after
	padSHA_before := ownHMAC(secret, byteLen, stepNo-1)
	padSHA_current := ownHMAC(secret, byteLen, stepNo)
	padSHA_after := ownHMAC(secret, byteLen, stepNo+1)

	var padSHA_collection [3][]byte = [3][]byte{padSHA_before, padSHA_current, padSHA_after}
	var codeDigits_collection = []string{}
	for i:=0; i<3; i++ {
		padSHA_truncated := truncate(padSHA_collection[i])
		codeDigits_collection = append(codeDigits_collection, digitCreation(padSHA_truncated, codeLen))
	}
	return codeDigits_collection
}

func totpCode() {
	var results []qrreader.TOTPParams = qrreader.GetEntries(false, true)
	//If you want to export a function, make the function definition in the file, CAPS
	var label string
	var issuer string
	var secret string 	
	var startTime int64 = 0
	var byteLen int = 64
	for i := 0; i<len(results); i++ {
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
			fmt.Println("Digits - Conversion Error:", err)
			return
		}
		var codeLen uint32 = uint32(codeLen64)
		var timeStepStr = results[i].Period
		if timeStepStr == "" {
			timeStepStr = "30"
		}
		timeStep, err := strconv.ParseInt(timeStepStr, 10, 64)
		fmt.Println("Timestep: ", timeStep)
		var stepNo int64 = timeCounter(timeStep, startTime) 
		if err != nil {
			fmt.Println("Period - Conversion Error:", err)
			return
		}
		fmt.Println("Label - ", label)
		fmt.Println("Issuer - ", issuer)
		fmt.Println(multipleTOTPCodes(secret, byteLen, stepNo, codeLen))	
	}
	//Sat 16 Aug 2025 00:00:00 BST
	//var padSHA = ownHMAC(secret, byteLen, timeStep, startTime)
	//var truncated = truncate(padSHA)
	//var digitCode = digitCreation(truncated, codeLen)
}

func main() {
	totpCode()

}
