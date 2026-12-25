package app

import "strings"

// wellKnown names the usual service of a port, with what to say about it. Rogue
// shows these without asking any model.
var wellKnown = map[int]struct{ name, means, matters string }{
	21:    {"ftp", "File transfer. An old way to copy files, without encryption", "Passwords cross the network in the clear, and some servers let anyone in"},
	22:    {"ssh", "Remote login. People use it to control a computer from a distance", "Whoever signs in here controls the machine, so old versions and weak logins matter"},
	23:    {"telnet", "Remote login from before encryption", "Everything typed can be read on the way, including passwords"},
	25:    {"smtp", "Mail delivery between servers", "A badly set up server may send mail for anyone"},
	53:    {"dns", "Name lookup. It turns names into addresses", "It can give away a list of a company's machines"},
	80:    {"http", "A website without encryption", "Pages, forms and hidden folders are worth a look"},
	110:   {"pop3", "Fetches mail", "The older kind sends passwords in the clear"},
	111:   {"rpcbind", "Tells others which services run here", "It can give away file shares"},
	135:   {"msrpc", "How Windows programs talk to each other", "It says a lot about a Windows machine"},
	139:   {"netbios", "Old Windows file sharing", "It may list shares and users"},
	143:   {"imap", "Reads mail on a server", "Mailboxes hold secrets"},
	389:   {"ldap", "A company's directory of people and machines", "It may answer without a login"},
	443:   {"https", "A website with encryption", "Pages, forms and hidden folders are worth a look"},
	445:   {"smb", "Windows file sharing", "Open shares and old versions have caused large break-ins"},
	1433:  {"mssql", "A Microsoft database", "Databases should rarely be reachable from outside"},
	1521:  {"oracle", "An Oracle database", "Databases should rarely be reachable from outside"},
	2049:  {"nfs", "Unix file sharing", "Shares may be open to anyone"},
	3306:  {"mysql", "A MySQL or MariaDB database", "Databases should rarely be reachable from outside"},
	3389:  {"rdp", "Remote desktop for Windows", "Whoever signs in here controls the machine"},
	5432:  {"postgresql", "A PostgreSQL database", "Databases should rarely be reachable from outside"},
	5900:  {"vnc", "Remote desktop", "Some servers have no password"},
	5985:  {"winrm", "Remote control for Windows", "Whoever signs in here can run commands"},
	6379:  {"redis", "A fast store for small pieces of data", "By default it asks for no password"},
	8000:  {"http", "Often a web app or a test site", "Test sites are easy to forget"},
	8080:  {"http", "Often a web app, a test site or an admin page", "Admin pages sometimes sit here by mistake"},
	8443:  {"https", "Often a web app or an admin page", "Admin pages sometimes sit here by mistake"},
	8888:  {"http", "Often a web app or a notebook", "Test sites are easy to forget"},
	9200:  {"elasticsearch", "A search database", "Older ones answer anyone"},
	27017: {"mongodb", "A MongoDB database", "Older ones ask for no password"},
}

// Service is the usual name of what runs on this port, or "".
func (p Port) Service() string {
	if p.Protocol != "tcp" && p.Number != 53 {
		return ""
	}
	return wellKnown[p.Number].name
}

// Web is "http" or "https" if a website probably answers here, or "".
func (p Port) Web() string {
	name, product := p.Service(), strings.ToLower(p.Product)
	switch {
	case p.Protocol != "" && p.Protocol != "tcp":
		return ""
	case name == "https" || strings.Contains(product, "https"):
		return "https"
	case name == "http":
		return "http"
	}
	for _, word := range []string{"http", "nginx", "apache", "tomcat", "iis", "jetty", "caddy", "lighttpd", "werkzeug", "express", "node.js"} {
		if strings.Contains(product, word) {
			return "http"
		}
	}
	return ""
}
