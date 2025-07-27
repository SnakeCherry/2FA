package main

import (
	"fmt"
	"time"
	"math"
	"crypto/sha1"
	"crypto/hmac"
	"encoding/base64"
)

func generateCounterValue(validTime int) int {
	var unixTime int64 = time.Now().Unix()
	var counterValue int = math.floor(unixtime / validTime)
	return counterValue
}

func generateToken(secret string, counterValue int) {
	 
}



func main() {
	generateToken("hello")
	fmt.Println("Hello World")
}
