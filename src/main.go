package main

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

func getS(secret string, byteLen int) []byte {
	var lenS int = len(secret)
	var byteArray = make([]byte, byteLen)
	for i := range lenS {
		byteArray[i] = secret[i]
	}
	return byteArray
}

func xorPads(byteArray []byte, byteLen int, isIpadTrue bool) []byte {
	//Arrays require constant size definition
	//This is a slice which can be dynamic
	var padArray = make([]byte, byteLen)
	if isIpadTrue == true {
		for i := range byteLen {
			padArray[i] = byteArray[i] ^ 0x36
			//XOR each byte in byteArray with 0x36
		}
	} else {
		for i := range byteLen {
			padArray[i] = byteArray[i] ^ 0x56
			//XOR each byte in byteArray with 0x36
		}
	}
	return padArray
}

func timeCounter(timeStep int64, startTime int64) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	var counterStepFloat float64 = math.Floor(float64(timeDiff) / float64(timeStep))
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
	var counterArray = arrayAppend(counterByte, ipadArray)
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
	var padAppend = arrayAppend(ipadSHA, opadArray)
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
	for i:=range 3 {
		padSHA_truncated := truncate(padSHA_collection[i])
		codeDigits_collection = append(codeDigits_collection, digitCreation(padSHA_truncated, codeLen))
	}
	return codeDigits_collection
}



func totpCode(codeLen uint32) {
	var secret string = "Hello there!"
	var byteLen int = 64
	var timeStep int64 = 30
	var startTime int64 = 1755385200
	//Sat 16 Aug 2025 00:00:00 BST
	//var padSHA = ownHMAC(secret, byteLen, timeStep, startTime)
	//var truncated = truncate(padSHA)
	//var digitCode = digitCreation(truncated, codeLen)
	var stepNo int64 = timeCounter(timeStep, startTime) 
	fmt.Println(multipleTOTPCodes(secret, byteLen, stepNo, codeLen))
}

func main() {
	totpCode(6)
}
