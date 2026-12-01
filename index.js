require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const mongoose = require('mongoose');
const {
    Client,
    GatewayIntentBits,
    Partials,
    AuditLogEvent,
    Events,
    PermissionsBitField,
    EmbedBuilder,
    REST,
    Routes,
    SlashCommandBuilder,
    ChannelType
} = require('discord.js');

// ============================================================================
// 1. WEB SERVER & HEALTHCHECK (RENDER KEEP-ALIVE)
// ============================================================================
const app = express();
const PORT = process.env.PORT || 3000;
app.get('/', (req, res) => {
    res.status(200).json({
        status: 'ONLINE',
        bot: 'Fotakenbot v3.0 Anti-Nuke',
        uptime: Math.floor(process.uptime()) + 's',
        db: mongoose.connection.readyState === 1 ? 'MongoDB Connected' : 'Local Fallback'
    });
});
app.listen(PORT, () => console.log(`[HTTP] Healthcheck active on port ${PORT}`));

// ============================================================================
// 2. CLOUD DATABASE (MONGODB ATLAS - OPTIONAL FALLBACK TO DISK/RAM)
// ============================================================================
const GuildSchema = new mongoose.Schema({
    guildId: { type: String, required: true, unique: true },
    enabled: { type: Boolean, default: false },
    whitelist: { type: [String], default: [] },
    logChannel: { type: String, default: null },
    backups: { type: Array, default: [] } // Tối đa 3 bản snapshot
});
const GuildModel = mongoose.models.GuildConfig || mongoose.model('GuildConfig', GuildSchema);

let dbConnected = false;
if (process.env.MONGO_URI) {
    mongoose.connect(process.env.MONGO_URI)
        .then(() => {
            dbConnected = true;
            console.log('[DB] Kết nối MongoDB Cloud thành công!');
        })
        .catch(err => console.error('[DB Error] Chuyển sang chế độ Local:', err.message));
}

// ============================================================================
// 3. KHỞI TẠO DISCORD CLIENT TỐI ƯU HIỆU NĂNG
// ============================================================================
const client = new Client({
    intents: [
        GatewayIntentBits.Guilds,
        GatewayIntentBits.GuildMembers,
        GatewayIntentBits.GuildModeration,
        GatewayIntentBits.GuildMessages,
        GatewayIntentBits.MessageContent,
        GatewayIntentBits.GuildWebhooks,
        GatewayIntentBits.GuildEmojisAndStickers
    ],
    partials: [Partials.Channel, Partials.Message, Partials.GuildMember, Partials.ThreadMember]
});

const PREFIX = '$';
const BACKUP_DIR = path.join(__dirname, 'backups');
if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR, { recursive: true });

// In-Memory Cache cho tốc độ phản hồi < 1ms
const cacheConfigs = new Map();     // guildId -> { enabled, whitelist: Set, logChannel, backups: [] }
const threatMatrix = new Map();     // `${guildId}_${userId}` -> { score, events, timer }
const raidTracker = new Map();      // `${guildId}_${userId}` -> number[]
const realtimeTimers = new Map();   // guildId -> Timeout
const restoreLocks = new Set();     // guildId (chống trùng lặp khi đang khôi phục)

const DANGEROUS_PERMS = [
    PermissionsBitField.Flags.Administrator,
    PermissionsBitField.Flags.ManageGuild,
    PermissionsBitField.Flags.ManageRoles,
    PermissionsBitField.Flags.ManageChannels,
    PermissionsBitField.Flags.BanMembers,
    PermissionsBitField.Flags.KickMembers,
    PermissionsBitField.Flags.ManageWebhooks,
    PermissionsBitField.Flags.ManageThreads,
    PermissionsBitField.Flags.MentionEveryone
];

const THREAT_WEIGHTS = {
    CHANNEL_DELETE: 5,
    ROLE_DELETE: 5,
    MASS_BAN: 5,
    MASS_KICK: 5,
    GUILD_UPDATE: 8,
    BOT_ADD: 10,
    WEBHOOK_CREATE: 8,
    PERM_ESCALATION: 10,
    ROLE_ASSIGN_ADMIN: 10,
    CHANNEL_CREATE_SPAM: 3,
    ROLE_CREATE_SPAM: 3,
    THREAD_DELETE_SPAM: 3,
    EMOJI_DELETE: 4,
    STICKER_DELETE: 4
};

// ============================================================================
// 4. ĐỒNG BỘ DỮ LIỆU RAM <-> MONGODB / DISK
// ============================================================================
async function loadGuildState(guildId) {
    if (cacheConfigs.has(guildId)) return cacheConfigs.get(guildId);

    let data = { enabled: false, whitelist: new Set(), logChannel: null, backups: [] };

    if (dbConnected) {
        const doc = await GuildModel.findOne({ guildId }).lean().catch(() => null);
        if (doc) {
            data = {
                enabled: doc.enabled,
                whitelist: new Set(doc.whitelist || []),
                logChannel: doc.logChannel || null,
                backups: (doc.backups || []).slice(-3)
            };
        }
    } else {
        const file = path.join(BACKUP_DIR, `${guildId}.json`);
        if (fs.existsSync(file)) {
            try {
                const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
                data = {
                    enabled: Boolean(parsed.enabled),
                    whitelist: new Set(parsed.whitelist || []),
                    logChannel: parsed.logChannel || null,
                    backups: (parsed.backups || []).slice(-3)
                };
            } catch {}
        }
    }

    cacheConfigs.set(guildId, data);
    return data;
}

function getGuildStateSync(guildId) {
    if (!cacheConfigs.has(guildId)) {
        cacheConfigs.set(guildId, { enabled: false, whitelist: new Set(), logChannel: null, backups: [] });
    }
    return cacheConfigs.get(guildId);
}

async function persistGuildState(guildId) {
    const state = getGuildStateSync(guildId);
    const payload = {
        guildId,
        enabled: state.enabled,
        whitelist: Array.from(state.whitelist),
        logChannel: state.logChannel,
        backups: state.backups.slice(-3)
    };

    // Lưu local dự phòng
    fs.promises.writeFile(
        path.join(BACKUP_DIR, `${guildId}.json`),
        JSON.stringify(payload),
        'utf8'
    ).catch(() => {});

    // Đồng bộ lên MongoDB Cloud
    if (dbConnected) {
        await GuildModel.updateOne({ guildId }, { $set: payload }, { upsert: true }).catch(() => {});
    }
}

// ============================================================================
// 5. HỆ THỐNG BACKUP & RESTORE REALTIME (TỐI ĐA 3 BẢN GẦN NHẤT)
// ============================================================================
async function buildDeepSnapshot(guild) {
    await guild.channels.fetch().catch(() => {});
    await guild.roles.fetch().catch(() => {});

    const roles = guild.roles.cache
        .filter(r => !r.managed && r.id !== guild.id)
        .sort((a, b) => b.position - a.position)
        .map(r => ({
            id: r.id,
            name: r.name,
            color: r.hexColor,
            hoist: r.hoist,
            permissions: r.permissions.bitfield.toString(),
            mentionable: r.mentionable,
            position: r.position
        }));

    const categories = guild.channels.cache
        .filter(c => c.type === ChannelType.GuildCategory)
        .sort((a, b) => a.position - b.position)
        .map(c => ({
            id: c.id,
            name: c.name,
            position: c.position,
            overwrites: c.permissionOverwrites.cache.map(o => ({
                id: o.id,
                type: o.type,
                allow: o.allow.bitfield.toString(),
                deny: o.deny.bitfield.toString()
            }))
        }));

    const channels = guild.channels.cache
        .filter(c => c.type !== ChannelType.GuildCategory && !c.isThread())
        .sort((a, b) => a.position - b.position)
        .map(c => ({
            id: c.id,
            name: c.name,
            type: c.type,
            parentId: c.parentId,
            topic: c.topic || null,
            nsfw: Boolean(c.nsfw),
            rateLimitPerUser: c.rateLimitPerUser || 0,
            bitrate: c.bitrate || null,
            userLimit: c.userLimit || null,
            position: c.position,
            overwrites: c.permissionOverwrites ? c.permissionOverwrites.cache.map(o => ({
                id: o.id,
                type: o.type,
                allow: o.allow.bitfield.toString(),
                deny: o.deny.bitfield.toString()
            })) : []
        }));

    return {
        timestamp: Date.now(),
        guildSettings: {
            name: guild.name,
            verificationLevel: guild.verificationLevel,
            defaultMessageNotifications: guild.defaultMessageNotifications
        },
        roles,
        categories,
        channels
    };
}

async function createBackup(guild, force = false) {
    if (!guild || restoreLocks.has(guild.id)) return null;
    const state = await loadGuildState(guild.id);
    if (!state.enabled && !force) return null;

    try {
        const snapshot = await buildDeepSnapshot(guild);
        state.backups.push(snapshot);
        while (state.backups.length > 3) state.backups.shift();
        await persistGuildState(guild.id);
        return snapshot;
    } catch (err) {
        console.error(`[Backup Error] ${guild.name}:`, err.message);
        return null;
    }
}

function triggerRealtimeBackup(guild) {
    if (!guild || restoreLocks.has(guild.id)) return;
    const state = getGuildStateSync(guild.id);
    if (!state.enabled) return;

    if (realtimeTimers.has(guild.id)) clearTimeout(realtimeTimers.get(guild.id));
    const timer = setTimeout(() => {
        realtimeTimers.delete(guild.id);
        createBackup(guild, false);
    }, 3000);
    realtimeTimers.set(guild.id, timer);
}

async function restoreBackup(guild) {
    if (restoreLocks.has(guild.id)) return false;
    const state = await loadGuildState(guild.id);
    if (!state.backups || state.backups.length === 0) return false;

    restoreLocks.add(guild.id);
    try {
        const latest = state.backups[state.backups.length - 1];

        // 1. Khôi phục cài đặt Server nếu bị đổi tên/phá hoại
        if (latest.guildSettings && guild.name !== latest.guildSettings.name) {
            await guild.setName(latest.guildSettings.name, 'Fotakenbot Auto-Restore').catch(() => {});
        }

        // 2. Khôi phục Roles bị thiếu
        const roleIdMap = new Map([[guild.id, guild.id]]);
        for (const rData of latest.roles) {
            let role = guild.roles.cache.find(r => r.name === rData.name && !r.managed);
            if (!role) {
                role = await guild.roles.create({
                    name: rData.name,
                    color: rData.color,
                    hoist: rData.hoist,
                    permissions: BigInt(rData.permissions),
                    mentionable: rData.mentionable,
                    reason: 'Fotakenbot Realtime Restore'
                }).catch(() => null);
            }
            if (role) roleIdMap.set(rData.id, role.id);
        }

        const buildOverwrites = (overwrites = []) =>
            overwrites
                .map(o => {
                    const targetId = o.type === 0 ? roleIdMap.get(o.id) : o.id;
                    if (!targetId) return null;
                    return {
                        id: targetId,
                        type: o.type,
                        allow: BigInt(o.allow),
                        deny: BigInt(o.deny)
                    };
                })
                .filter(Boolean);

        // 3. Khôi phục Categories & Permission Overwrites
        const catIdMap = new Map();
        for (const catData of latest.categories) {
            let cat = guild.channels.cache.find(c => c.type === ChannelType.GuildCategory && c.name === catData.name);
            if (!cat) {
                cat = await guild.channels.create({
                    name: catData.name,
                    type: ChannelType.GuildCategory,
                    position: catData.position,
                    permissionOverwrites: buildOverwrites(catData.overwrites),
                    reason: 'Fotakenbot Realtime Restore'
                }).catch(() => null);
            } else {
                await cat.permissionOverwrites.set(buildOverwrites(catData.overwrites)).catch(() => {});
            }
            if (cat) catIdMap.set(catData.id, cat.id);
        }

        // 4. Khôi phục Channels, Vị trí & Permission Overwrites
        for (const chData of latest.channels) {
            let ch = guild.channels.cache.find(c => c.name === chData.name && c.type === chData.type);
            const parentId = chData.parentId ? catIdMap.get(chData.parentId) || null : null;
            if (!ch) {
                await guild.channels.create({
                    name: chData.name,
                    type: chData.type,
                    parent: parentId,
                    topic: chData.topic,
                    nsfw: chData.nsfw,
                    rateLimitPerUser: chData.rateLimitPerUser,
                    position: chData.position,
                    permissionOverwrites: buildOverwrites(chData.overwrites),
                    reason: 'Fotakenbot Realtime Restore'
                }).catch(() => {});
            } else if (ch.permissionOverwrites) {
                await ch.permissionOverwrites.set(buildOverwrites(chData.overwrites)).catch(() => {});
            }
        }

        return true;
    } finally {
        setTimeout(() => restoreLocks.delete(guild.id), 5000);
    }
}

// Chu kỳ tự động sao lưu mỗi 30 phút
setInterval(() => {
    client.guilds.cache.forEach(guild => createBackup(guild, false));
}, 30 * 60 * 1000);

// ============================================================================
// 6. ANTI-NUKE ENGINE & CHỐNG BYPASS ĐA TẦNG
// ============================================================================
async function resolveExecutor(guild, auditType) {
    try {
        const logs = await guild.fetchAuditLogs({ limit: 1, type: auditType });
        const entry = logs.entries.first();
        if (!entry) return null;
        if (Date.now() - entry.createdTimestamp > 7000) return null;
        return entry.executor?.id || null;
    } catch {
        return null;
    }
}

async function stripAllDangerousRoles(guild, member) {
    if (!member) return;
    const riskyRoles = member.roles.cache.filter(r =>
        r.id !== guild.id &&
        !r.managed &&
        DANGEROUS_PERMS.some(perm => r.permissions.has(perm))
    );
    if (riskyRoles.size > 0) {
        await member.roles.remove(riskyRoles, '[Fotakenbot] Tước toàn bộ quyền nguy hiểm').catch(() => {});
    }
}

async function punishNuker(guild, executorId, reasons) {
    const state = getGuildStateSync(guild.id);
    const member = await guild.members.fetch(executorId).catch(() => null);

    // Lớp 1: Tước sạch role nguy hiểm ngay lập tức (dưới 50ms)
    await stripAllDangerousRoles(guild, member);

    // Lớp 2: Ban vĩnh viễn khỏi server
    let isBanned = false;
    if (member && member.bannable) {
        await member.ban({ reason: `[Fotakenbot v3.0] Anti-Nuke: ${reasons.join(' + ')}` }).then(() => { isBanned = true; }).catch(() => {});
    } else {
        await guild.members.ban(executorId, { reason: `[Fotakenbot v3.0] Anti-Nuke: ${reasons.join(' + ')}` }).then(() => { isBanned = true; }).catch(() => {});
    }

    // Lớp 3: Ghi log cảnh báo đỏ
    const logCh = guild.channels.cache.get(state.logChannel) ||
        guild.channels.cache.find(c =>
            c.type === ChannelType.GuildText &&
            c.permissionsFor(guild.members.me)?.has(PermissionsBitField.Flags.SendMessages)
        );

    if (logCh) {
        const embed = new EmbedBuilder()
            .setColor('#FF0033')
            .setTitle('🛡️ FOTAKENBOT V3.0 — ĐÃ TIÊU DIỆT MỐI ĐE DỌA!')
            .addFields(
                { name: 'Đối tượng tấn công', value: `<@${executorId}> (\`${executorId}\`)`, inline: true },
                { name: 'Hành vi phát hiện', value: reasons.map(r => `\`${r}\``).join(' • '), inline: true },
                {
                    name: 'Biện pháp đã thực thi',
                    value: isBanned
                        ? '✅ Đã **TƯỚC QUYỀN** + **BAN VĨNH VIỄN** + Kích hoạt khôi phục.'
                        : '⚠️ Đã **TƯỚC SẠCH ROLE NGUY HIỂM** (Hãy kéo role Fotakenbot lên cao nhất để ban được đối tượng này).'
                }
            )
            .setTimestamp();
        logCh.send({ embeds: [embed] }).catch(() => {});
    }

    // Lớp 4: Tự động khôi phục dữ liệu nếu có phá hoại cấu trúc
    if (reasons.some(r => ['CHANNEL_DELETE', 'ROLE_DELETE', 'GUILD_UPDATE'].includes(r))) {
        await restoreBackup(guild);
    }
}

async function evaluateThreat(guild, executorId, actionName) {
    if (!executorId || executorId === client.user.id || executorId === guild.ownerId) return;
    if (restoreLocks.has(guild.id)) return;

    const state = getGuildStateSync(guild.id);
    if (!state.enabled) return;
    if (state.whitelist.has(executorId)) return; // Chỉ miễn nhiễm theo User ID trực tiếp

    // Hủy backup realtime ngay lập tức nếu có dấu hiệu tấn công để bảo vệ bản sạch
    if (realtimeTimers.has(guild.id)) {
        clearTimeout(realtimeTimers.get(guild.id));
        realtimeTimers.delete(guild.id);
    }

    const key = `${guild.id}_${executorId}`;
    const weight = THREAT_WEIGHTS[actionName] || 4;
    const record = threatMatrix.get(key) || { score: 0, events: [], timer: null };

    if (record.timer) clearTimeout(record.timer);
    record.score += weight;
    record.events.push(actionName);

    // Đạt >= 8 điểm trong cửa sổ 15 giây -> trừng phạt tức thì
    if (record.score >= 8) {
        threatMatrix.delete(key);
        await punishNuker(guild, executorId, record.events);
        return;
    }

    record.timer = setTimeout(() => threatMatrix.delete(key), 15000);
    threatMatrix.set(key, record);
}

// ============================================================================
// 7. GIÁM SÁT AUDIT LOG REALTIME & TOÀN BỘ SỰ KIỆN DISCORD
// ============================================================================
client.on(Events.GuildAuditLogEntryCreate, async (entry, guild) => {
    if (!guild || !entry.executorId) return;
    const state = getGuildStateSync(guild.id);
    if (!state.enabled) return;
    if (entry.executorId === client.user.id || entry.executorId === guild.ownerId || state.whitelist.has(entry.executorId)) return;

    // Chống trick 1: Chỉnh sửa quyền của Role để nâng cấp quyền nguy hiểm
    if (entry.action === AuditLogEvent.RoleUpdate) {
        const permChange = entry.changes?.find(c => c.key === 'permissions');
        if (permChange) {
            const newPerms = new PermissionsBitField(BigInt(permChange.new ?? 0));
            if (DANGEROUS_PERMS.some(p => newPerms.has(p))) {
                const role = guild.roles.cache.get(entry.targetId);
                if (role && !role.managed && role.editable) {
                    await role.setPermissions(BigInt(permChange.old ?? 0), '[Fotakenbot] Chặn bypass nâng quyền Role').catch(() => {});
                }
                await evaluateThreat(guild, entry.executorId, 'PERM_ESCALATION');
            }
        }
    }

    // Chống trick 2: Tự gán Role có quyền Admin/Manage cho tài khoản phụ không nằm trong Whitelist
    if (entry.action === AuditLogEvent.MemberRoleUpdate) {
        const addedRoles = entry.changes?.find(c => c.key === '$add')?.new || [];
        const hasRiskyRole = addedRoles.some(r => {
            const roleObj = guild.roles.cache.get(r.id);
            return roleObj && DANGEROUS_PERMS.some(p => roleObj.permissions.has(p));
        });

        if (hasRiskyRole) {
            const targetMember = await guild.members.fetch(entry.targetId).catch(() => null);
            if (targetMember && !state.whitelist.has(targetMember.id)) {
                await stripAllDangerousRoles(guild, targetMember);
            }
            await evaluateThreat(guild, entry.executorId, 'ROLE_ASSIGN_ADMIN');
        }
    }
});

client.on('channelDelete', async (ch) => {
    if (!ch.guild) return;
    const exec = await resolveExecutor(ch.guild, AuditLogEvent.ChannelDelete);
    await evaluateThreat(ch.guild, exec, 'CHANNEL_DELETE');
});

client.on('channelCreate', async (ch) => {
    if (!ch.guild) return;
    const exec = await resolveExecutor(ch.guild, AuditLogEvent.ChannelCreate);
    await evaluateThreat(ch.guild, exec, 'CHANNEL_CREATE_SPAM');
    triggerRealtimeBackup(ch.guild);
});

client.on('channelUpdate', async (_, newCh) => {
    if (newCh.guild) triggerRealtimeBackup(newCh.guild);
});

client.on('roleDelete', async (role) => {
    const exec = await resolveExecutor(role.guild, AuditLogEvent.RoleDelete);
    await evaluateThreat(role.guild, exec, 'ROLE_DELETE');
});

client.on('roleCreate', async (role) => {
    const exec = await resolveExecutor(role.guild, AuditLogEvent.RoleCreate);
    await evaluateThreat(role.guild, exec, 'ROLE_CREATE_SPAM');
    triggerRealtimeBackup(role.guild);
});

client.on('roleUpdate', async (_, newRole) => {
    triggerRealtimeBackup(newRole.guild);
});

client.on('threadDelete', async (thread) => {
    if (!thread.guild) return;
    const exec = await resolveExecutor(thread.guild, AuditLogEvent.ThreadDelete);
    await evaluateThreat(thread.guild, exec, 'THREAD_DELETE_SPAM');
});

client.on('guildBanAdd', async (ban) => {
    const exec = await resolveExecutor(ban.guild, AuditLogEvent.MemberBanAdd);
    await evaluateThreat(ban.guild, exec, 'MASS_BAN');
});

client.on('guildMemberRemove', async (member) => {
    const exec = await resolveExecutor(member.guild, AuditLogEvent.MemberKick);
    if (exec) await evaluateThreat(member.guild, exec, 'MASS_KICK');
});

client.on('webhooksUpdate', async (channel) => {
    const exec = await resolveExecutor(channel.guild, AuditLogEvent.WebhookCreate);
    if (exec) {
        const hooks = await channel.fetchWebhooks().catch(() => []);
        for (const wh of hooks.values()) {
            if (wh.owner?.id === exec) await wh.delete('[Fotakenbot] Xóa Webhook trái phép').catch(() => {});
        }
        await evaluateThreat(channel.guild, exec, 'WEBHOOK_CREATE');
    }
});

client.on('guildMemberAdd', async (member) => {
    if (!member.user.bot) return;
    const state = getGuildStateSync(member.guild.id);
    if (!state.enabled) return;

    const exec = await resolveExecutor(member.guild, AuditLogEvent.BotAdd);
    if (exec && exec !== member.guild.ownerId && !state.whitelist.has(exec)) {
        await member.ban({ reason: '[Fotakenbot v3.0] Chặn Bot lạ xâm nhập' }).catch(() => {});
        await evaluateThreat(member.guild, exec, 'BOT_ADD');
    }
});

client.on('emojiDelete', async (emoji) => {
    const exec = await resolveExecutor(emoji.guild, AuditLogEvent.EmojiDelete);
    await evaluateThreat(emoji.guild, exec, 'EMOJI_DELETE');
});

client.on('stickerDelete', async (sticker) => {
    const exec = await resolveExecutor(sticker.guild, AuditLogEvent.StickerDelete);
    await evaluateThreat(sticker.guild, exec, 'STICKER_DELETE');
});

client.on('guildUpdate', async (_, newGuild) => {
    const exec = await resolveExecutor(newGuild, AuditLogEvent.GuildUpdate);
    await evaluateThreat(newGuild, exec, 'GUILD_UPDATE');
    triggerRealtimeBackup(newGuild);
});

// ============================================================================
// 8. CHẶN RAID NO-PERM (EXTERNAL APP / USER APP / MASS MENTION)
// ============================================================================
client.on('messageCreate', async (message) => {
    if (!message.guild || message.author.bot) return;
    const state = await loadGuildState(message.guild.id);

    if (state.enabled && message.author.id !== message.guild.ownerId && !state.whitelist.has(message.author.id)) {
        const interactorId = message.interactionMetadata?.user?.id;
        const isExternalApp = Boolean(interactorId && !message.guild.members.cache.has(interactorId));
        const isMassPing = message.mentions.everyone || message.mentions.users.size >= 5;

        if (isExternalApp || isMassPing) {
            const key = `${message.guild.id}_${message.author.id}`;
            const now = Date.now();
            const hits = (raidTracker.get(key) || []).filter(t => now - t < 5000);
            hits.push(now);
            raidTracker.set(key, hits);

            if (isExternalApp || hits.length >= 2) {
                await message.delete().catch(() => {});
                if (message.member?.moderatable) {
                    await message.member.timeout(30 * 60 * 1000, '[Fotakenbot v3.0] Chặn Raid No-Perm / External App').catch(() => {});
                }
                return;
            }
        }
    }

    if (!message.content.startsWith(PREFIX)) return;
    const args = message.content.slice(PREFIX.length).trim().split(/ +/);
    const command = args.shift()?.toLowerCase();
    await handleCommand(message, command, args, false);
});

// ============================================================================
// 9. SLASH COMMANDS (/) & PREFIX COMMANDS ($)
// ============================================================================
client.once('ready', async () => {
    console.log(`🚀 Fotakenbot v3.0 Enterprise Online: ${client.user.tag}`);

    for (const guild of client.guilds.cache.values()) {
        await loadGuildState(guild.id);
        await createBackup(guild, false);
    }

    const commands = [
        new SlashCommandBuilder().setName('help').setDescription('Xem bảng điều khiển Fotakenbot v3.0 Anti-Nuke'),
        new SlashCommandBuilder()
            .setName('antinuke')
            .setDescription('Bật/tắt lá chắn Anti-Nuke')
            .addStringOption(o => o.setName('status').setDescription('Trạng thái').setRequired(true)
                .addChoices({ name: 'Enable (Bật)', value: 'enable' }, { name: 'Disable (Tắt)', value: 'disable' })),
        new SlashCommandBuilder()
            .setName('whitelist')
            .setDescription('Quản lý Whitelist theo User ID (Chỉ Owner)')
            .addStringOption(o => o.setName('action').setDescription('Thao tác').setRequired(true)
                .addChoices({ name: 'Add', value: 'add' }, { name: 'Remove', value: 'remove' }, { name: 'List', value: 'list' }))
            .addUserOption(o => o.setName('user').setDescription('Thành viên').setRequired(false)),
        new SlashCommandBuilder()
            .setName('backup')
            .setDescription('Quản lý Backup Realtime')
            .addStringOption(o => o.setName('action').setDescription('Thao tác').setRequired(true)
                .addChoices({ name: 'Create (Sao lưu ngay)', value: 'create' }, { name: 'Restore (Khôi phục)', value: 'restore' })),
        new SlashCommandBuilder()
            .setName('setlog')
            .setDescription('Chọn kênh nhận cảnh báo bảo mật')
            .addChannelOption(o => o.setName('channel').setDescription('Kênh văn bản').setRequired(true)),
        new SlashCommandBuilder()
            .setName('panic')
            .setDescription('KHẨN CẤP: Tước quyền nguy hiểm khỏi toàn bộ role trong server ngay lập tức')
    ].map(c => c.toJSON());

    const rest = new REST({ version: '10' }).setToken(process.env.TOKEN);
    await rest.put(Routes.applicationCommands(client.user.id), { body: commands }).catch(console.error);
});

client.on('interactionCreate', async (interaction) => {
    if (!interaction.isChatInputCommand()) return;
    const args = [];
    if (interaction.commandName === 'antinuke') args.push(interaction.options.getString('status'));
    if (interaction.commandName === 'whitelist') {
        args.push(interaction.options.getString('action'));
        const u = interaction.options.getUser('user');
        if (u) args.push(u.id);
    }
    if (interaction.commandName === 'backup') args.push(interaction.options.getString('action'));
    if (interaction.commandName === 'setlog') args.push(interaction.options.getChannel('channel')?.id);
    await handleCommand(interaction, interaction.commandName, args, true);
});

async function handleCommand(ctx, command, args, isSlash) {
    const guild = ctx.guild;
    const author = isSlash ? ctx.user : ctx.author;
    const reply = (payload) => ctx.reply(payload);

    if (command === 'help') {
        const embed = new EmbedBuilder()
            .setColor('#00FF99')
            .setTitle('🛡️ Fotakenbot v3.0 | Anti-Nuke Enterprise')
            .setDescription('> Chặn đứng mọi đợt tấn công của nuker — Phản hồi dưới 50ms.\n\n**Danh sách lệnh (`$` hoặc `/`):**')
            .addFields(
                { name: '🔒 Lá chắn chính', value: '`$antinuke enable` / `disable` — Bật/tắt bảo vệ toàn diện' },
                { name: '👑 Whitelist (Chỉ Owner)', value: '`$whitelist add @user` | `remove @user` | `list`' },
                { name: '💾 Backup Realtime', value: '`$backup create` | `$backup restore` (Lưu tự động mỗi 30p + realtime, tối đa 3 bản)' },
                { name: '📡 Kênh cảnh báo', value: '`$setlog #channel` — Thiết lập kênh nhận thông báo khi chặn nuke' },
                { name: '🚨 Chế độ khẩn cấp', value: '`$panic` — Khóa cứng toàn bộ quyền Admin/Manage của mọi role nếu phát hiện biến cố' }
            )
            .setFooter({ text: 'Lưu ý: Đặt role Fotakenbot lên vị trí CAO NHẤT (ngay dưới Owner).' });
        return reply({ embeds: [embed] });
    }

    // Khóa quyền tuyệt đối: Chỉ Server Owner mới được điều khiển cấu hình
    if (author.id !== guild.ownerId) {
        return reply({ content: '❌ **Truy cập bị từ chối:** Chỉ **Server Owner** mới có quyền sử dụng lệnh này!', ephemeral: true });
    }

    const state = await loadGuildState(guild.id);

    if (command === 'antinuke') {
        const sub = args[0]?.toLowerCase();
        if (sub === 'enable') {
            state.enabled = true;
            await createBackup(guild, true);
            return reply('✅ **Fotakenbot v3.0 Anti-Nuke đã BẬT!** Lá chắn đa tầng & Backup Realtime đã kích hoạt.');
        }
        if (sub === 'disable') {
            state.enabled = false;
            await persistGuildState(guild.id);
            return reply('⚠️ **Fotakenbot v3.0 Anti-Nuke đã TẮT.**');
        }
        return reply('ℹ️ Dùng: `$antinuke enable` hoặc `$antinuke disable`');
    }

    if (command === 'whitelist') {
        const action = args[0]?.toLowerCase();
        const targetId = args[1]?.replace(/[<@!>]/g, '');
        if (action === 'add' && targetId) {
            state.whitelist.add(targetId);
            await persistGuildState(guild.id);
            return reply(`✅ Đã cấp quyền miễn nhiễm Whitelist cho <@${targetId}> (\`${targetId}\`).`);
        }
        if (action === 'remove' && targetId) {
            state.whitelist.delete(targetId);
            await persistGuildState(guild.id);
            return reply(`🗑️ Đã gỡ <@${targetId}> khỏi danh sách Whitelist.`);
        }
        if (action === 'list') {
            const list = Array.from(state.whitelist).map(id => `• <@${id}> (\`${id}\`)`).join('\n') || 'Trống';
            return reply(`📋 **Danh sách Whitelist (User ID):**\n${list}`);
        }
        return reply('ℹ️ Dùng: `$whitelist add @user`, `$whitelist remove @user`, hoặc `$whitelist list`');
    }

    if (command === 'backup') {
        const action = args[0]?.toLowerCase();
        if (action === 'create') {
            await createBackup(guild, true);
            return reply(`💾 Đã chụp snapshot sâu thành công! Hiện đang lưu **${state.backups.length}/3** bản gần nhất.`);
        }
        if (action === 'restore') {
            if (isSlash) await ctx.deferReply();
            const ok = await restoreBackup(guild);
            const msg = ok ? '♻️ **Khôi phục hoàn tất!** Đã tái tạo Role, Danh mục, Kênh & Quyền từ bản mới nhất.' : '❌ Chưa có bản sao lưu nào.';
            return isSlash ? ctx.editReply(msg) : ctx.reply(msg);
        }
    }

    if (command === 'setlog') {
        const chId = args[0]?.replace(/[<#>]/g, '');
        if (!chId) return reply('ℹ️ Dùng: `$setlog #ten-kenh`');
        state.logChannel = chId;
        await persistGuildState(guild.id);
        return reply(`📡 Đã đặt kênh nhận cảnh báo Anti-Nuke tại <#${chId}>.`);
    }

    if (command === 'panic') {
        if (isSlash) await ctx.deferReply();
        let lockedCount = 0;
        for (const role of guild.roles.cache.values()) {
            if (!role.managed && role.id !== guild.id && role.editable) {
                const cleanPerms = role.permissions.remove(DANGEROUS_PERMS);
                if (cleanPerms.bitfield !== role.permissions.bitfield) {
                    await role.setPermissions(cleanPerms, '[Fotakenbot PANIC MODE] Khóa quyền khẩn cấp').catch(() => {});
                    lockedCount++;
                }
            }
        }
        const msg = `🚨 **PANIC MODE KÍCH HOẠT!** Đã tước toàn bộ quyền Admin/Manage khỏi **${lockedCount}** role trong server để cô lập cuộc tấn công.`;
        return isSlash ? ctx.editReply(msg) : ctx.reply(msg);
    }
}

client.login(process.env.TOKEN);
