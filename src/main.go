package main

import (
	"fmt"
	"time"
	"math"
	"crypto/sha1"
	"encoding/binary"
)

func getS(secret string, byteLen int) []byte {
	var lenS int = len(secret)
	var byteArray = make([]byte, byteLen)
	for i:= 0; i<lenS; i++ {
		byteArray[i] = secret[i]
	}
	return byteArray
}

func xorPads(byteArray []byte, byteLen int, isIpadTrue bool) []byte {
	//Arrays require constant size definition
	//This is a slice which can be dynamic
	var padArray = make([]byte, byteLen)
	if (isIpadTrue == true) {
		for i:=0; i<byteLen; i++ {
			padArray[i] = byteArray[i] ^ 0x36
			//XOR each byte in byteArray with 0x36
		}
	}
	else {
		for i:=0; i<byteLen; i++ {
			padArray[i] = byteArray[i] ^ 0x56
			//XOR each byte in byteArray with 0x36
		}
	}
	return padArray
}


func timeCounter(timeStep int64, startTime int64) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	fmt.Println("Difference in time: ", timeDiff)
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
	for i:=0; i<len(origArray); i++ {
    	appendedArray[i] = ipadArray[i]
    }
    for i:=len(origArray); i<size; i++ {
    	appendedArray[i] = appendant[i-len(origArray)]
    }
    return appendedArray
}



func counterAppend(stepNo int64, ipadArray []byte) []byte {
	var counterByte = make([]byte, 4)
	binary.BigEndian.PutUint32(counterByte, 31415926)
	var counterArray = arrayAppend(counterByte, ipadArray)
	return counterArray
	
}

func shaHash(preHashArray []byte) []byte {
	var sha = sha1.New()
	sha.Write(preHashArray)
	var hashArray = sha.Sum(nil)
	return hashArray
}



func ownHMAC(secret string, byteLen int, timeStep int64, startTime int64) []byte {
	var byteArray = getS(secret, byteLen)
	var ipadArray = xorPads(byteArray, byteLen, true)
	var stepNo = timeCounter(timeStep, startTime)
	var ipadCounterArray = counterAppend(stepCounter, ipadArray) 
	var ipadSHA = shaHash(ipadCounterArray)
		
	var opadArray = xorPads(byteArray, byteLen, false)
	var padAppend = arrayAppend(ipadSHA, opadArray)
	var padSHA = shaHash(padAppend)
	return padSHA
}



func main() {
	//var byteLen int = 64
	//var byteArray = getS("ABCDEFGHIJKL238294", byteLen)
	//var ipadArray = xorPads(byteArray, byteLen)
	//fmt.Println(ipadArray)	
	//var startTime int64 = 1755385200
	////Sat 16 Aug 2025 00:00:00 BST
	//var timeStep int64 = 30
	//var counterStep int64 = timeCounter(timeStep, startTime)
	//fmt.Println("Counter Step: ", counterStep)
	//fmt.Print("SHA-1 HASH:", shaHash(byteArray))


}




































