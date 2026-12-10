package main

// unsupportedServices is what setup says, on a Unix it does not install
// services on yet (not Linux, macOS, FreeBSD or OpenBSD; S-449-2), in place
// of a service step: that it is not supported, with no command that is not
// there.
func unsupportedServices(goos string) platformNote {
	return platformNote{
		en: "Installing Shentu's services (the patrol, the daily report and the bot) is not supported on " + goos + " yet; setup leaves them as they are.",
		zh: "這個平台（" + goos + "）還沒支援安裝 Shentu 的服務（巡邏、日報和 bot），setup 不會更動它們。",
	}
}

// unsupportedBlock is what setup says there when the bot is to block: it
// cannot change the firewall there yet.
func unsupportedBlock(goos string) platformNote {
	return platformNote{
		en: "The bot cannot block addresses on " + goos + " yet.",
		zh: "這個平台（" + goos + "）的 bot 還不能封鎖位址。",
	}
}
