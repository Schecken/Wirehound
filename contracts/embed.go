package contracts

import _ "embed"

//go:embed m1.sql
var Migration string

//go:embed m2.sql
var CaptureMigration string

//go:embed m3.sql
var ReceiverMigration string

//go:embed m4.sql
var UsageMigration string

//go:embed m5.sql
var PolicyMigration string

//go:embed privacy.json
var Privacy string

//go:embed m6.sql
var RepeatMigration string

//go:embed ad-privacy.json
var AdPrivacy string

//go:embed ad-privacy.rules
var AdSignatures string
