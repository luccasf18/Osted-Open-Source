export type Guild = { id: string; name: string; owner_id: string };

export type Channel = {
  id: string;
  parent_id: string | null;
  kind: 0 | 1 | 2; // category, text, voice
  name: string;
  position: number;
  permissions: number;
};

export type Role = { id: string; name: string; position: number; permissions: number; is_everyone: boolean };

export type GuildDetail = Guild & {
  permissions: number;
  channels: Channel[];
  roles: Role[];
  my_top_position: number;
};

export type Message = {
  id: string;
  channel_id: string;
  author_id: string;
  author_name: string;
  author_avatar: string | null;
  author_accent: number;
  content: string;
  mention_everyone: boolean;
  mentions: string[];
  created_at: string;
  edited_at: string | null;
  attachments?: Attachment[];
  /** Which channel key encrypted it (see msgcrypto.ts). */
  epoch?: number;
  /** Set when the message could not be opened: "before" = sent before this device could read the channel, "copy" = an old message posted again. */
  locked?: "before" | "broken" | "copy";
  /** "changed": signed by an identity different from the one this PC knew for the author. */
  trust?: "changed";
};

export type Attachment = {
  id: string;
  kind: "image" | "video" | "audio" | "file";
  mime: string;
  name: string;
  size: number;
  width?: number;
  height?: number;
  /** Signed path on the API (valid 1-2 days) to the encrypted bytes; prefix with the API address. */
  url: string;
  /** The file's own key and IV (from inside the encrypted message). */
  key?: string;
  iv?: string;
};

export type Member = {
  id: string;
  username: string;
  avatar: string | null;
  accent: number;
  status: string;
  timeout_until: string | null;
  roles: string[];
};

// Must match server/internal/perm/perm.go
export const P = {
  VIEW_CHANNEL: 1 << 0,
  SEND_MESSAGES: 1 << 1,
  ATTACH_FILES: 1 << 2,
  MENTION_EVERYONE: 1 << 3,
  MANAGE_MESSAGES: 1 << 4,
  CONNECT: 1 << 5,
  SPEAK: 1 << 6,
  STREAM: 1 << 7,
  CREATE_INVITE: 1 << 8,
  MANAGE_CHANNELS: 1 << 9,
  MANAGE_ROLES: 1 << 10,
  KICK_MEMBERS: 1 << 11,
  BAN_MEMBERS: 1 << 12,
  MODERATE_MEMBERS: 1 << 13,
  VIEW_AUDIT_LOG: 1 << 14,
  MANAGE_GUILD: 1 << 15,
  ADMINISTRATOR: 1 << 16,
} as const;

export const has = (bits: number, p: number) => (bits & p) === p;
