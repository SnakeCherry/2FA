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



