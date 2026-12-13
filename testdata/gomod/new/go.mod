module example.com/demo

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/net v0.33.0
	example.com/internal/tools v0.0.0
	github.com/old/name v1.0.0
)

require golang.org/x/text v0.21.0 // indirect

replace example.com/internal/tools => ./tools

replace github.com/old/name => github.com/new/name v1.2.0

replace github.com/old/name v1.0.0 => github.com/exact/name v1.0.1
