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

func xorPads(byteArray []byte, byteLen int) []byte {
	//Arrays require constant size definition
	//This is a slice which can be dynamic
	var ipadArray = make([]byte, byteLen)
	for i:=0; i<byteLen; i++ {
		ipadArray[i] = byteArray[i] ^ 0x36
		//XOR each byte in byteArray with 0x36
	}
	return ipadArray
}


func timeCounter(timeStep int64, startTime int64) int64 {
	var timeDiff int64 = time.Now().Unix() - startTime
	fmt.Println("Difference in time: ", timeDiff)
	var counterStepFloat float64 = math.Floor(float64(timeDiff) / float64(timeStep))
	if counterStepFloat >= math.MaxInt64 || counterStepFloat <= math.MinInt64 {
		fmt.Println("Counter far too large - most likely an error")
		return 0
	}
	var counterStep int64 = int64(counterStepFloat)
	return counterStep
}


func counterAppend(counterStep int64, ipadArray []byte) []byte {
	var counterByte = make([]byte, 4)
	binary.BigEndian.PutUint32(counterByte, 31415926)
	var newArray = make([]byte, (len(ipadArray) + 4))
	for i:=0; i<len(ipadArray); i++ {
		newArray[i] = ipadArray[i]
	}
	for i:=len(ipadArray); i<(len(ipadArray)+4); i++ {
		newArray[i] = counterByte[i-len(ipadArray)]
	}
	return newArray
}

func shaHash(byteArray []byte) []byte {
	var sha = sha1.New()
	sha.Write(byteArray)
	var hashedKey = sha.Sum(nil)
	return hashedKey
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




































