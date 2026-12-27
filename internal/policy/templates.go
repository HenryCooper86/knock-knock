package policy

// Template is a set of rules to start from. Its groups are empty until
// devices are put in them, so applying one opens nothing by itself.
type Template struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	About  string   `json:"about"`
	Groups []string `json:"groups"` // the groups to put devices in afterwards
	Text   string   `json:"text"`
	// Devices are what such a network usually has. They give a drawing
	// something to start from, and are no part of the rules.
	Devices []Sample `json:"devices"`
}

// Sample is a device as a drawing shows it: a name, a group and a picture.
type Sample struct {
	Name  string `json:"name"`
	Group string `json:"group"`
	Look  string `json:"look"`
}

// Templates are the starting points offered to a new network.
var Templates = []Template{
	{
		ID: "home", Name: "A family at home",
		About:   "Family devices reach each other and the shared things. A visitor's device reaches the shared things only.",
		Groups:  []string{"family", "shared", "guests"},
		Devices: []Sample{{"laptop", "family", "laptop"}, {"phone", "family", "phone"}, {"nas", "shared", "storage"}, {"tv", "shared", "tv"}},
		Text: `# A family at home. Put each device in one group:
#   family   the family's own laptops and phones
#   shared   the printer, the NAS, the TV
#   guests   a visitor's device
allow @family -> @family: any
allow @family -> @shared: any
allow @guests -> @shared: tcp/80, tcp/443, tcp/631   # web pages and printing

# What must stay true, whatever is changed later.
check not @guests -> @family
check not @shared -> @family
`,
	},
	{
		ID: "office", Name: "An office with guests",
		About:   "Staff use the servers and printers, the IT people look after every device, and guests can print.",
		Groups:  []string{"staff", "it", "servers", "printers", "guests"},
		Devices: []Sample{{"desk-1", "staff", "computer"}, {"desk-2", "staff", "laptop"}, {"it-laptop", "it", "laptop"}, {"files", "servers", "storage"}, {"intranet", "servers", "server"}, {"print-server", "printers", "printer"}},
		Text: `# An office with guests. Put each device in a group:
#   staff     people's laptops and phones
#   it        the laptops of the people who look after the rest
#   servers   file and web servers
#   printers
#   guests    a visitor's or contractor's device
allow @staff -> @servers: tcp/80, tcp/443, tcp/445, icmp   # web apps and files
allow @staff, @guests -> @printers: tcp/631, tcp/9100      # printing
allow @it -> @staff, @servers, @printers: tcp/22, tcp/3389, icmp   # administration

# What must stay true, whatever is changed later.
check not @guests -> @servers
check not @guests -> @staff
check not @printers -> @servers
`,
	},
	{
		ID: "servers", Name: "Servers only",
		About:   "Admins log in to the servers, the servers reach the database, and nothing reaches an admin's laptop.",
		Groups:  []string{"admins", "servers", "db", "monitoring"},
		Devices: []Sample{{"admin-laptop", "admins", "laptop"}, {"app-1", "servers", "server"}, {"app-2", "servers", "server"}, {"db-1", "db", "storage"}, {"metrics", "monitoring", "server"}},
		Text: `# Servers only. Put each device in a group:
#   admins       the laptops of the people who run the servers
#   servers      application servers
#   db           database servers
#   monitoring   what collects metrics
allow @admins -> @servers, @db: tcp/22, icmp   # administration
allow @servers -> @db: tcp/5432                # only the servers use the database
allow @monitoring -> @servers, @db: tcp/9100, icmp

# What must stay true, whatever is changed later.
# A server that was broken into must not reach an admin's laptop.
check not @servers -> @admins
check not @db -> @admins
check not @monitoring -> @db: tcp/5432
`,
	},
}
