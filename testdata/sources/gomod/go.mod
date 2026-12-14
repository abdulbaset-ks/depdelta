module example.com/app

go 1.22

require (
	example.com/inside v1.0.0
	example.com/outside v1.0.0
	golang.org/x/text v0.21.0
)

replace example.com/inside => ./internal/inside

replace example.com/outside => ../../outside
