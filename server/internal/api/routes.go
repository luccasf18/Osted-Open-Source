package api

import "github.com/osted/osted/server/internal/perm"

func (s *Server) registerRoutes() {
	pub := Policy{Scope: Public}
	authed := Policy{Scope: Authed}
	guild := func(p perm.Bits) Policy { return Policy{Scope: Guild, Need: p} }
	channel := func(p perm.Bits) Policy { return Policy{Scope: Channel, Need: p} }

	s.route("GET /healthz", pub, s.health)

	// Identity and sessions
	s.route("POST /v1/auth/register", pub, s.register)
	s.route("POST /v1/auth/login", pub, s.login)
	s.route("POST /v1/auth/refresh", pub, s.refresh)
	s.route("POST /v1/auth/logout", authed, s.logout)
	s.route("POST /v1/auth/logout-all", authed, s.logoutAll)
	s.route("POST /v1/auth/password", authed, s.changePassword)
	s.route("GET /v1/sessions", authed, s.listSessions)
	s.route("DELETE /v1/sessions/{sessionID}", authed, s.revokeOwnSession)
	s.route("GET /v1/users/@me", authed, s.me)

	// Account approval (owners only; 404 for everyone else)
	s.route("GET /v1/admin/accounts/pending", authed, s.listPending)
	s.route("POST /v1/admin/accounts/{userID}/approve", authed, s.approveAccount)
	s.route("DELETE /v1/admin/accounts/{userID}", authed, s.rejectAccount)
	s.route("PATCH /v1/users/@me", authed, s.updateProfile)
	s.route("PUT /v1/e2ee/device", authed, s.putDeviceKey)
	s.route("GET /v1/e2ee/identity", authed, s.getMyIdentity)
	s.route("PUT /v1/e2ee/identity", authed, s.createIdentity)
	s.route("GET /v1/e2ee/identity/recovery", authed, s.getRecovery)
	s.route("PUT /v1/e2ee/identity/recovery", authed, s.replaceRecovery)
	s.route("POST /v1/e2ee/identity/reset", authed, s.resetIdentity)
	s.route("GET /v1/e2ee/devices", authed, s.listMyDevices)
	s.route("POST /v1/e2ee/devices/{sessionID}/approve", authed, s.approveDevice)
	s.route("POST /v1/e2ee/device/approval-request", authed, s.askApproval)
	s.route("GET /v1/e2ee/device/approval", authed, s.getApproval)
	s.route("DELETE /v1/e2ee/device/approval", authed, s.doneApproval)
	s.route("GET /v1/users/{userID}/identity", authed, s.getUserIdentity)
	s.route("POST /v1/users/@me/2fa/setup", authed, s.totpSetup)
	s.route("POST /v1/users/@me/2fa/enable", authed, s.totpEnable)
	s.route("POST /v1/users/@me/2fa/disable", authed, s.totpDisable)
	s.route("PUT /v1/users/@me/avatar", authed, s.uploadAvatar)
	s.route("DELETE /v1/users/@me/avatar", authed, s.deleteAvatar)
	s.route("GET /v1/users/{userID}", authed, s.getUser)
	s.route("GET /v1/avatars/{userID}/{hash}", pub, s.getAvatar)

	// Real time
	s.route("POST /v1/gateway/ticket", authed, s.gatewayTicket)

	// Servers
	s.route("POST /v1/guilds", authed, s.createGuild)
	s.route("GET /v1/guilds", authed, s.listGuilds)
	s.route("GET /v1/guilds/{guildID}", guild(0), s.getGuild)
	s.route("DELETE /v1/guilds/{guildID}", guild(0), s.deleteGuild) // owner check inside
	s.route("GET /v1/guilds/{guildID}/members", guild(0), s.listMembers)
	s.route("GET /v1/guilds/{guildID}/voice-states", guild(0), s.voiceStates)
	s.route("DELETE /v1/guilds/{guildID}/members/@me", guild(0), s.leaveGuild)
	s.route("POST /v1/guilds/{guildID}/members/{userID}/kick", guild(perm.KickMembers), s.kickMember)
	s.route("POST /v1/guilds/{guildID}/members/{userID}/ban", guild(perm.BanMembers), s.banMember)
	s.route("DELETE /v1/guilds/{guildID}/bans/{userID}", guild(perm.BanMembers), s.unbanMember)
	s.route("POST /v1/guilds/{guildID}/members/{userID}/timeout", guild(perm.ModerateMembers), s.timeoutMember)
	s.route("GET /v1/guilds/{guildID}/audit-log", guild(perm.ViewAuditLog), s.auditLog)

	// Roles
	s.route("POST /v1/guilds/{guildID}/roles", guild(perm.ManageRoles), s.createRole)
	s.route("PATCH /v1/guilds/{guildID}/roles/{roleID}", guild(perm.ManageRoles), s.updateRole)
	s.route("DELETE /v1/guilds/{guildID}/roles/{roleID}", guild(perm.ManageRoles), s.deleteRole)
	s.route("PUT /v1/guilds/{guildID}/members/{userID}/roles/{roleID}", guild(perm.ManageRoles), s.addMemberRole)
	s.route("DELETE /v1/guilds/{guildID}/members/{userID}/roles/{roleID}", guild(perm.ManageRoles), s.removeMemberRole)

	// Channels
	s.route("POST /v1/guilds/{guildID}/channels", guild(perm.ManageChannels), s.createChannel)
	s.route("DELETE /v1/channels/{channelID}", channel(perm.ManageChannels), s.deleteChannel)
	s.route("PUT /v1/channels/{channelID}/overwrites/{kind}/{targetID}", channel(perm.ManageRoles), s.putOverwrite)
	s.route("DELETE /v1/channels/{channelID}/overwrites/{kind}/{targetID}", channel(perm.ManageRoles), s.deleteOverwrite)

	// Invites
	s.route("POST /v1/guilds/{guildID}/invites", guild(perm.CreateInvite), s.createInvite)
	s.route("POST /v1/invites/{code}", authed, s.joinInvite)

	// Messages
	s.route("GET /v1/channels/{channelID}/messages", channel(perm.ViewChannel), s.listMessages)
	s.route("GET /v1/channels/{channelID}/e2ee", channel(perm.ViewChannel), s.channelE2EE)
	s.route("POST /v1/channels/{channelID}/e2ee/epochs", channel(perm.SendMessages), s.createEpoch)
	s.route("POST /v1/channels/{channelID}/messages", channel(perm.SendMessages), s.createMessage)
	s.route("POST /v1/channels/{channelID}/attachments", channel(perm.AttachFiles), s.uploadAttachment)
	s.route("GET /v1/files/{fileID}/{name}", pub, s.getFile)
	s.route("PATCH /v1/channels/{channelID}/messages/{messageID}", channel(perm.SendMessages), s.editMessage)
	s.route("DELETE /v1/channels/{channelID}/messages/{messageID}", channel(perm.ViewChannel), s.deleteMessage)

	// Voice and screen share
	s.route("POST /v1/channels/{channelID}/voice", channel(perm.Connect), s.voiceToken)
	s.route("PUT /v1/channels/{channelID}/voice/screen", channel(perm.Stream), s.claimScreen)
	s.route("DELETE /v1/channels/{channelID}/voice/screen", channel(perm.Connect), s.releaseScreen)
	s.route("PUT /v1/channels/{channelID}/voice/watch/{identity}", channel(perm.Connect), s.watchScreen)
	s.route("DELETE /v1/channels/{channelID}/voice/watch/{identity}", channel(perm.Connect), s.unwatchScreen)
}

func (s *Server) health(r *Req) error { return r.JSON(200, map[string]string{"status": "ok"}) }
