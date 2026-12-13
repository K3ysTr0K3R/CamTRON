package brute

var DefaultONVIFPorts = []int{80, 443, 8000, 8080, 2020, 8899, 5000}

var DefaultRTSPPorts = []int{554, 8554, 5544, 8555, 10554, 5554, 1554, 7070, 1935}

var DefaultUsernames = []string{
	"admin", "root", "user", "guest", "service", "administrator", "Admin", "supervisor",
}

var DefaultPasswords = []string{
	"admin", "12345", "password", "123456", "admin123", "888888", "666666",
	"password1", "root", "guest", "", "1234", "12345678", "123456789",
	"admin888", "Admin12345", "Hik12345", "hik12345", "Password1", "qwerty", "abc123",
}

var DefaultRTSPPaths = []string{
	"/",
	"/live",
	"/stream",
	"/video",
	"/h264",
	"/mpeg4",
	"/onvif1",
	"/onvif2",
	"/cam/realmonitor?channel=1&subtype=0",
	"/cam/realmonitor?channel=1&subtype=1",
	"/Streaming/Channels/101",
	"/Streaming/Channels/102",
	"/Streaming/Channels/201",
	"/Streaming/Channels/1",
	"/Streaming/Channels/2",
	"/ISAPI/Streaming/Channels/101",
	"/h264/ch1/main/av_stream",
	"/h264/ch1/sub/av_stream",
	"/user=admin_password=admin_channel=1_stream=0.sdp?real_stream",
	"/live/ch00_0",
	"/live/ch00_1",
	"/axis-media/media.amp",
	"/media/video1",
	"/videoMain",
	"/11",
	"/12",
	"/1",
}
