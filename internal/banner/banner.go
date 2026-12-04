package banner

const art = `
   _
  | |__   ___  _   _ _ __   ___ ___
  | '_ \ / _ \| | | | '_ \ / __/ _ \
  | |_) | (_) | |_| | | | | (_|  __/
  |_.__/ \___/ \__,_|_| |_|\___\___|
`

func Render(version string, color bool) string {
	tag := "        github.com/fecailabs  v" + version
	if color {
		return "\x1b[32m" + art + "\x1b[0m\x1b[90m" + tag + "\x1b[0m\n"
	}
	return art + tag + "\n"
}
