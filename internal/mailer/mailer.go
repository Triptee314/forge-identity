package mailer

import "net/smtp"

type Mailer struct {
	addr string // host:port of the mail server, e.g. localhost:1025
	from string
}

func New(addr, from string) *Mailer { return &Mailer{addr: addr, from: from} }

func (m *Mailer) SendOTP(to, code string) error {
	msg := "From: " + m.from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: Your IMG Forge verification code\r\n\r\n" +
		"Your verification code is " + code + ". It expires in 10 minutes.\r\n"
	return smtp.SendMail(m.addr, nil, m.from, []string{to}, []byte(msg))
}