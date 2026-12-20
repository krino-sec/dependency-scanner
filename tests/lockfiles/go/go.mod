module example.invalid/kw/app

go 1.24.0

require (
	example.invalid/kw/prod-a v1.2.3
	example.invalid/kw/Mixed/v2 v2.0.1
)

require example.invalid/kw/trans-b v0.0.0-20250101000000-aaaaaaaaaaaa // indirect

replace example.invalid/kw/prod-a => example.invalid/fork/prod-a v1.2.4
