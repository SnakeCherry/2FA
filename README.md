# 2FA

Making my own 2FA implementation

## Plan of Action:
+ https://www.hendrik-erz.de/post/understanding-totp-two-factor-authentication-eli5
+ https://github.com/pquerna/otp

Look through these two links

---

Look at .env files in Go to hide the secret

---
## Using asdf

To see all versions of golang:
`asdf list all golang`
Then select a number as the version

`asdf install golang <version>`
This install it for the whole user

Then for a specific repo, once installed for the whole user
`asdf set golang <version>`

E.g. `asdf set golang 1.24.5`


---
## How to run a program in Go?

`go build main.go`
`./main`

OR

`go run main.go` - does build and run in one 

IF you have multiple go files, `go run .` or `go run file_1.go file_2.go file_3.go`

OR 

Depending on Output Location

`go build -o ../build/out`
Relative to location of main.go

Then go to the `out` folder and do
`./main`
To get an output

To begin a project, one needs to initialise it 

`go mod init <module-name>`
`go mod tidy`

The module name is a url to where the module is kept, so if used by another in the future, it has a direct way of pointing to it.
E.g.
In the go.mod file, it would look like
`github.com/user-name/repo-name`

---

# Steps for making a 2FA application:
## QR code scanner to read the Url 
+ `otpauth://totp/Service%20Name:test@example.com?secret=CLAH6OEOV52XVYTKHGKBERP42IUZHY4D&issuer=Example%20Service`
+ In the form of that above

### What can be extracted from QR Code?
+ Name of Email/User
+ Secret
+ Issuer - which service is this QR code/2FA for


## TOTP
+ Take the secret and current time to generate a HMAC hash using SHA1 which is 20 bytes long
+ Extract 4 bytes from the hash = 32-bit number
+ Turn them into a number of 4-10 digits
    + 6 is usually standard



---


# How does this all work?

## What even is TOTP?
+ TOTP is an algorithm called Time-Based One-Time Password 
+ It is the successor to HOTP which is HMAC-based One-Time Password

### How do TOTP and HOTP link?
+ TOTP = HOTP(K, T), where T = no of time steps taken from T_0(initial counter time) and current Unix time and K = shared secret
+ HOTP(K,C) = Truncate(HMAC-SHA-1(K,C)) where C = counter value, and K = shared secret
    + Therefore, TOTP(K, T) = Truncate(HMAC-SHA-1(K, T))
    + Difference now is inclusion of time
    + T = math.floor[(Current Unix Time - T_0) / X] -> X is value of timestep. E.g. X=30 for 30 seconds
    + Therefore every 30s T increments by one

## What algorithms can be used to generate the shared secret?
+ HMAC-SHA-1
+ HMAC-SHA-256
+ HMAC-SHA-512
    + But it depends on what the server provides


---

Plan:

Imagine we receive the shared secret through a QR code
+ We need a way to read and decipher the QR Code

Imagine we have the QR Code Text -> 
+ Extract the Service
+ Extract the Name/Email
+ Extract the secret


    
Create a struct -> 
struct App {
    Service: String,
    Name/Email: String,
    Secret: String,
    T_0: Int
    X: Int
    encryption: Int
    #For encryption, create a dictionary (1 == HMAC-SHA-1, 2= HMAC-SHA256, 3 = HMAC-SHA-512)
}




