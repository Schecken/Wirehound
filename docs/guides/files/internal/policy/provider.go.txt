package policy

import "strings"

// Deliberately narrower than the application catalogue. Use stable provider
// families, not IP owners, shared cloud suffixes or user-supplied app names.
// A match says nothing about the purpose of another request to this address.
var providerFamilies = map[string]string{
	"chatgpt.com": "OpenAI", "openai.com": "OpenAI", "oaistatic.com": "OpenAI", "oaiusercontent.com": "OpenAI",
	"apple.com": "Apple", "icloud.com": "Apple", "icloud-content.com": "Apple", "aaplimg.com": "Apple",
	"google.com": "Google", "googlevideo.com": "Google", "youtube.com": "Google", "ytimg.com": "Google", "gstatic.com": "Google",
	"microsoft.com": "Microsoft", "microsoftonline.com": "Microsoft", "office.com": "Microsoft",
	"office365.com": "Microsoft", "live.com": "Microsoft", "windowsupdate.com": "Microsoft",
	"facebook.com": "Meta", "fbcdn.net": "Meta", "instagram.com": "Meta", "whatsapp.com": "Meta", "whatsapp.net": "Meta",
	"netflix.com": "Netflix", "nflxvideo.net": "Netflix", "nflximg.net": "Netflix",
	"tiktok.com": "TikTok", "tiktokcdn.com": "TikTok", "snapchat.com": "Snap", "twitter.com": "X", "x.com": "X",
	"spotify.com": "Spotify", "scdn.co": "Spotify", "amazon.com": "Amazon", "amazonvideo.com": "Amazon", "primevideo.com": "Amazon",
	"reddit.com": "Reddit", "yahoo.com": "Yahoo", "discord.com": "Discord", "github.com": "GitHub",
	"dropbox.com": "Dropbox", "twitch.tv": "Twitch", "disneyplus.com": "Disney",
}

// WebProvider accepts a validated, normalised hostname. More specific
// built-in service rules take precedence. Never infer an ad classification.
func WebProvider(host string) string {
	if service, ok := AdEndpoint(host); ok {
		return service.Provider
	}
	for host != "" {
		if provider := providerFamilies[host]; provider != "" {
			return provider
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return ""
}

// Saved summaries can contain only display names the estimator emits.
var knownProviders = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range providerFamilies {
		names[name] = true
	}
	for _, service := range endpoints {
		names[service.Provider] = true
	}
	return names
}()

func KnownWebProvider(name string) bool { return knownProviders[name] }
