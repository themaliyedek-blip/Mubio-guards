import asyncio
import html
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import asyncpg
from aiohttp import web
from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatMemberStatus, ChatType, ParseMode
from aiogram.exceptions import (
    TelegramBadRequest,
    TelegramForbiddenError,
    TelegramRetryAfter,
)
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    BotCommand,
    CallbackQuery,
    ChatMemberUpdated,
    ChatPermissions,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from redis.asyncio import Redis


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("mubio-guards")


BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
OWNER_ID_RAW = os.getenv("OWNER_ID", "").strip()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
REDIS_URL = os.getenv("REDIS_URL", "").strip()
PORT = int(os.getenv("PORT", "8080"))

if not BOT_TOKEN:
    raise RuntimeError("BOT_TOKEN tanımlanmamış.")

if not OWNER_ID_RAW.isdigit():
    raise RuntimeError("OWNER_ID yalnızca rakamlardan oluşmalıdır.")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL tanımlanmamış.")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://",
        "postgresql://",
        1,
    )

OWNER_ID = int(OWNER_ID_RAW)
GROUP_TYPES = {ChatType.GROUP, ChatType.SUPERGROUP}

router = Router()
pool: asyncpg.Pool | None = None
redis_client: Redis | None = None


class BroadcastState(StatesGroup):
    waiting_content = State()
    waiting_confirmation = State()


async def create_tables():
    assert pool is not None

    await pool.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            telegram_id BIGINT PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            created_at TIMESTAMPTZ DEFAULT NOW(),
            last_seen_at TIMESTAMPTZ DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS groups (
            chat_id BIGINT PRIMARY KEY,
            title TEXT NOT NULL,
            active BOOLEAN NOT NULL DEFAULT TRUE,
            protection_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            flood_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            links_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            words_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            verification_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            welcome_enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ DEFAULT NOW(),
            updated_at TIMESTAMPTZ DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS super_moderators (
            user_id BIGINT PRIMARY KEY,
            added_by BIGINT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS warnings (
            id BIGSERIAL PRIMARY KEY,
            chat_id BIGINT NOT NULL,
            user_id BIGINT NOT NULL,
            moderator_id BIGINT NOT NULL,
            reason TEXT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS banned_words (
            id BIGSERIAL PRIMARY KEY,
            chat_id BIGINT NOT NULL,
            word TEXT NOT NULL,
            created_by BIGINT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT NOW(),
            UNIQUE(chat_id, word)
        );

        CREATE TABLE IF NOT EXISTS moderation_logs (
            id BIGSERIAL PRIMARY KEY,
            chat_id BIGINT NOT NULL,
            target_user_id BIGINT,
            actor_user_id BIGINT,
            action TEXT NOT NULL,
            reason TEXT,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS verified_members (
            chat_id BIGINT NOT NULL,
            user_id BIGINT NOT NULL,
            verified_at TIMESTAMPTZ DEFAULT NOW(),
            PRIMARY KEY(chat_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS broadcasts (
            id BIGSERIAL PRIMARY KEY,
            creator_id BIGINT NOT NULL,
            content TEXT NOT NULL,
            total_count INTEGER NOT NULL DEFAULT 0,
            success_count INTEGER NOT NULL DEFAULT 0,
            failure_count INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        """
    )


async def save_user(user):
    if not user or not pool:
        return

    await pool.execute(
        """
        INSERT INTO users (telegram_id, username, first_name)
        VALUES ($1, $2, $3)
        ON CONFLICT (telegram_id) DO UPDATE SET
            username = EXCLUDED.username,
            first_name = EXCLUDED.first_name,
            last_seen_at = NOW()
        """,
        user.id,
        user.username,
        user.first_name,
    )


async def register_group(chat_id: int, title: str):
    assert pool is not None

    await pool.execute(
        """
        INSERT INTO groups (chat_id, title)
        VALUES ($1, $2)
        ON CONFLICT (chat_id) DO UPDATE SET
            title = EXCLUDED.title,
            active = TRUE,
            updated_at = NOW()
        """,
        chat_id,
        title,
    )


async def deactivate_group(chat_id: int):
    assert pool is not None

    await pool.execute(
        """
        UPDATE groups
        SET active = FALSE, updated_at = NOW()
        WHERE chat_id = $1
        """,
        chat_id,
    )


async def get_group(chat_id: int):
    assert pool is not None

    return await pool.fetchrow(
        "SELECT * FROM groups WHERE chat_id = $1",
        chat_id,
    )


async def active_groups():
    assert pool is not None

    return await pool.fetch(
        """
        SELECT chat_id, title
        FROM groups
        WHERE active = TRUE
        ORDER BY title
        """
    )


async def is_super(user_id: int) -> bool:
    if user_id == OWNER_ID:
        return True

    assert pool is not None

    result = await pool.fetchval(
        "SELECT 1 FROM super_moderators WHERE user_id = $1",
        user_id,
    )
    return bool(result)


async def is_admin(bot: Bot, chat_id: int, user_id: int) -> bool:
    if user_id == OWNER_ID:
        return True

    try:
        member = await bot.get_chat_member(chat_id, user_id)
        return member.status in {
            ChatMemberStatus.ADMINISTRATOR,
            ChatMemberStatus.CREATOR,
        }
    except Exception:
        return False


async def log_action(
    chat_id: int,
    action: str,
    target_user_id=None,
    actor_user_id=None,
    reason=None,
):
    assert pool is not None

    await pool.execute(
        """
        INSERT INTO moderation_logs (
            chat_id,
            target_user_id,
            actor_user_id,
            action,
            reason
        )
        VALUES ($1, $2, $3, $4, $5)
        """,
        chat_id,
        target_user_id,
        actor_user_id,
        action,
        reason,
    )


def command_argument(message: Message) -> str:
    parts = (message.text or "").split(maxsplit=1)
    return parts[1].strip() if len(parts) > 1 else ""


def parse_duration(value: str):
    match = re.fullmatch(r"(\d+)(m|h|d)", value.casefold())

    if not match:
        return None

    amount = int(match.group(1))
    unit = match.group(2)

    if amount < 1:
        return None

    if unit == "m":
        return timedelta(minutes=amount)

    if unit == "h":
        return timedelta(hours=amount)

    return timedelta(days=amount)


def mention(user) -> str:
    safe_name = html.escape(user.full_name)
    return f"<a href='tg://user?id={user.id}'>{safe_name}</a>"


async def get_reply_target(message: Message):
    reply = message.reply_to_message

    if not reply or not reply.from_user:
        await message.answer(
            "Bu komutu hedef kullanıcının mesajına yanıt vererek kullan."
        )
        return None

    return reply.from_user


async def safe_delete(message: Message):
    try:
        await message.delete()
    except (TelegramBadRequest, TelegramForbiddenError):
        pass


async def delete_later(message: Message, seconds: int):
    await asyncio.sleep(seconds)
    await safe_delete(message)


def group_panel_keyboard(group):
    def status_icon(column: str):
        return "✅" if group[column] else "❌"

    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=(
                        f"{status_icon('protection_enabled')} "
                        "Genel koruma"
                    ),
                    callback_data="setting:protection_enabled",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{status_icon('flood_enabled')} Flood",
                    callback_data="setting:flood_enabled",
                ),
                InlineKeyboardButton(
                    text=f"{status_icon('links_enabled')} Bağlantı",
                    callback_data="setting:links_enabled",
                ),
            ],
            [
                InlineKeyboardButton(
                    text=(
                        f"{status_icon('words_enabled')} "
                        "Kelime filtresi"
                    ),
                    callback_data="setting:words_enabled",
                )
            ],
            [
                InlineKeyboardButton(
                    text=(
                        f"{status_icon('verification_enabled')} "
                        "Doğrulama"
                    ),
                    callback_data="setting:verification_enabled",
                ),
                InlineKeyboardButton(
                    text=(
                        f"{status_icon('welcome_enabled')} "
                        "Karşılama"
                    ),
                    callback_data="setting:welcome_enabled",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="🔄 Yenile",
                    callback_data="panel:refresh",
                ),
                InlineKeyboardButton(
                    text="❌ Kapat",
                    callback_data="panel:close",
                ),
            ],
        ]
    )


def super_panel_keyboard():
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="📢 Toplu duyuru",
                    callback_data="super:broadcast",
                )
            ],
            [
                InlineKeyboardButton(
                    text="👥 Gruplar",
                    callback_data="super:groups",
                ),
                InlineKeyboardButton(
                    text="📊 İstatistik",
                    callback_data="super:stats",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="❌ Kapat",
                    callback_data="panel:close",
                )
            ],
        ]
    )


def verification_keyboard(chat_id: int, user_id: int):
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ İnsanım, doğrula",
                    callback_data=f"verify:{chat_id}:{user_id}",
                )
            ]
        ]
    )


def broadcast_keyboard():
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Tüm gruplara gönder",
                    callback_data="broadcast:confirm",
                )
            ],
            [
                InlineKeyboardButton(
                    text="❌ İptal",
                    callback_data="broadcast:cancel",
                )
            ],
        ]
    )


@router.message(CommandStart())
async def start_handler(message: Message):
    await save_user(message.from_user)

    await message.answer(
        "<b>🛡 Mubio Guards</b>\n\n"
        "Mubio Community grup güvenlik ve moderasyon botu.\n\n"
        "Grup paneli: <code>/panel</code>\n"
        "Merkez paneli: <code>/superpanel</code>\n"
        "Yardım: <code>/yardim</code>"
    )


@router.message(Command("yardim"))
async def help_handler(message: Message):
    await message.answer(
        "<b>📚 Mubio Guards Yardım</b>\n\n"
        "<b>Üye komutları</b>\n"
        "/kurallar\n"
        "/uyarilarim\n\n"
        "<b>Yönetici komutları</b>\n"
        "/panel\n"
        "/uyar sebep\n"
        "/sustur 10m sebep\n"
        "/susturac\n"
        "/sil\n"
        "/at sebep\n"
        "/yasakla sebep\n"
        "/yasakkaldir kullanıcı_id\n"
        "/kelimeekle kelime\n"
        "/kelimesil kelime\n\n"
        "<b>Merkez komutları</b>\n"
        "/superpanel\n"
        "/duyuru\n"
        "/supermodekle kullanıcı_id\n"
        "/supermodsil kullanıcı_id"
    )


@router.message(Command("kurallar"))
async def rules_handler(message: Message):
    await message.answer(
        "<b>📜 Mubio Community Kuralları</b>\n\n"
        "1. Hakaret, taciz ve tehdit yasaktır.\n"
        "2. İzinsiz reklam ve kanal daveti yasaktır.\n"
        "3. Zararlı yazılım ve hesap çalma içeriği yasaktır.\n"
        "4. Token, API anahtarı veya şifre paylaşmayın.\n"
        "5. Paylaştığınız kodun ne yaptığını açıklayın.\n"
        "6. Üyelere reklam amacıyla özel mesaj göndermeyin.\n"
        "7. Kaynak sahiplerine ve lisanslara saygı gösterin."
    )


@router.message(Command("uyarilarim"))
async def my_warnings_handler(message: Message):
    if message.chat.type not in GROUP_TYPES:
        await message.answer("Bu komut grup içinde kullanılmalıdır.")
        return

    assert pool is not None

    count = await pool.fetchval(
        """
        SELECT COUNT(*)
        FROM warnings
        WHERE chat_id = $1
          AND user_id = $2
          AND created_at > NOW() - INTERVAL '30 days'
        """,
        message.chat.id,
        message.from_user.id,
    )

    await message.answer(f"Aktif uyarı sayın: <b>{count}/5</b>")


@router.message(Command("panel"))
async def panel_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        await message.answer("Grup paneli yalnızca grup içinde açılır.")
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        await message.answer(
            "Bu paneli yalnızca grup yöneticileri açabilir."
        )
        return

    await register_group(
        message.chat.id,
        message.chat.title or "Adsız grup",
    )

    group = await get_group(message.chat.id)

    await message.answer(
        "<b>🛡 MUBIO GUARDS</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"Grup: <b>{html.escape(message.chat.title or 'Adsız grup')}</b>\n\n"
        "Değiştirmek istediğin ayara dokun.",
        reply_markup=group_panel_keyboard(group),
    )


@router.callback_query(F.data.startswith("setting:"))
async def setting_callback(callback: CallbackQuery, bot: Bot):
    if not callback.message:
        return

    if callback.message.chat.type not in GROUP_TYPES:
        await callback.answer(
            "Bu ayar grup içinde değiştirilir.",
            show_alert=True,
        )
        return

    if not await is_admin(
        bot,
        callback.message.chat.id,
        callback.from_user.id,
    ):
        await callback.answer(
            "Yönetici yetkisi gerekli.",
            show_alert=True,
        )
        return

    setting = callback.data.split(":", 1)[1]

    allowed_settings = {
        "protection_enabled",
        "flood_enabled",
        "links_enabled",
        "words_enabled",
        "verification_enabled",
        "welcome_enabled",
    }

    if setting not in allowed_settings:
        await callback.answer("Geçersiz ayar.", show_alert=True)
        return

    assert pool is not None

    await pool.execute(
        f"""
        UPDATE groups
        SET {setting} = NOT {setting},
            updated_at = NOW()
        WHERE chat_id = $1
        """,
        callback.message.chat.id,
    )

    group = await get_group(callback.message.chat.id)

    await callback.message.edit_reply_markup(
        reply_markup=group_panel_keyboard(group)
    )
    await callback.answer("Ayar güncellendi.")


@router.callback_query(F.data == "panel:refresh")
async def refresh_panel_callback(callback: CallbackQuery):
    if not callback.message:
        return

    group = await get_group(callback.message.chat.id)

    if group:
        await callback.message.edit_reply_markup(
            reply_markup=group_panel_keyboard(group)
        )

    await callback.answer("Panel yenilendi.")


@router.callback_query(F.data == "panel:close")
async def close_panel_callback(callback: CallbackQuery):
    if callback.message:
        await safe_delete(callback.message)

    await callback.answer()


@router.message(Command("superpanel"))
async def super_panel_handler(message: Message):
    if message.chat.type != ChatType.PRIVATE:
        await message.answer(
            "Güvenlik nedeniyle süper paneli botun özel mesajında aç."
        )
        return

    if not await is_super(message.from_user.id):
        await message.answer("Bu panel için yetkin bulunmuyor.")
        return

    assert pool is not None

    group_count = await pool.fetchval(
        "SELECT COUNT(*) FROM groups WHERE active = TRUE"
    )
    user_count = await pool.fetchval(
        "SELECT COUNT(*) FROM users"
    )
    action_count = await pool.fetchval(
        "SELECT COUNT(*) FROM moderation_logs"
    )

    role = (
        "Kurucu"
        if message.from_user.id == OWNER_ID
        else "Süper Moderatör"
    )

    await message.answer(
        "<b>🛡 MUBIO GUARDS MERKEZİ</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"Aktif grup: <b>{group_count}</b>\n"
        f"Kayıtlı kullanıcı: <b>{user_count}</b>\n"
        f"Moderasyon işlemi: <b>{action_count}</b>\n"
        f"Yetki: <b>{role}</b>",
        reply_markup=super_panel_keyboard(),
    )


@router.callback_query(F.data == "super:stats")
async def super_stats_callback(callback: CallbackQuery):
    if not await is_super(callback.from_user.id):
        await callback.answer("Yetkin yok.", show_alert=True)
        return

    assert pool is not None

    group_count = await pool.fetchval(
        "SELECT COUNT(*) FROM groups WHERE active = TRUE"
    )
    user_count = await pool.fetchval(
        "SELECT COUNT(*) FROM users"
    )
    action_count = await pool.fetchval(
        "SELECT COUNT(*) FROM moderation_logs"
    )

    await callback.answer(
        f"Aktif grup: {group_count}\n"
        f"Kayıtlı kullanıcı: {user_count}\n"
        f"Moderasyon işlemi: {action_count}",
        show_alert=True,
    )


@router.callback_query(F.data == "super:groups")
async def super_groups_callback(callback: CallbackQuery):
    if not await is_super(callback.from_user.id):
        await callback.answer("Yetkin yok.", show_alert=True)
        return

    groups = await active_groups()

    if not groups:
        text = "Henüz kayıtlı aktif grup yok."
    else:
        lines = [
            f"• {html.escape(row['title'])} — "
            f"<code>{row['chat_id']}</code>"
            for row in groups[:50]
        ]
        text = "<b>👥 Aktif gruplar</b>\n\n" + "\n".join(lines)

    if callback.message:
        await callback.message.answer(text)

    await callback.answer()


@router.message(Command("supermodekle"))
async def add_supermod_handler(message: Message):
    if message.from_user.id != OWNER_ID:
        await message.answer("Bu komut yalnızca kurucuya açıktır.")
        return

    user_id = command_argument(message)

    if not user_id.isdigit():
        await message.answer(
            "Kullanım: <code>/supermodekle 123456789</code>"
        )
        return

    assert pool is not None

    await pool.execute(
        """
        INSERT INTO super_moderators (user_id, added_by)
        VALUES ($1, $2)
        ON CONFLICT (user_id) DO NOTHING
        """,
        int(user_id),
        message.from_user.id,
    )

    await message.answer(
        f"<code>{user_id}</code> süper moderatör yapıldı."
    )


@router.message(Command("supermodsil"))
async def remove_supermod_handler(message: Message):
    if message.from_user.id != OWNER_ID:
        await message.answer("Bu komut yalnızca kurucuya açıktır.")
        return

    user_id = command_argument(message)

    if not user_id.isdigit():
        await message.answer(
            "Kullanım: <code>/supermodsil 123456789</code>"
        )
        return

    assert pool is not None

    await pool.execute(
        "DELETE FROM super_moderators WHERE user_id = $1",
        int(user_id),
    )

    await message.answer(
        f"<code>{user_id}</code> süper moderatör yetkisinden çıkarıldı."
    )


@router.message(Command("uyar"))
async def warn_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        await message.answer("Yönetici yetkisi gerekli.")
        return

    target = await get_reply_target(message)

    if not target:
        return

    if target.is_bot:
        await message.answer("Bot hesaplarına uyarı verilemez.")
        return

    reason = command_argument(message) or "Kural ihlali"

    assert pool is not None

    await pool.execute(
        """
        INSERT INTO warnings (
            chat_id,
            user_id,
            moderator_id,
            reason
        )
        VALUES ($1, $2, $3, $4)
        """,
        message.chat.id,
        target.id,
        message.from_user.id,
        reason,
    )

    count = await pool.fetchval(
        """
        SELECT COUNT(*)
        FROM warnings
        WHERE chat_id = $1
          AND user_id = $2
          AND created_at > NOW() - INTERVAL '30 days'
        """,
        message.chat.id,
        target.id,
    )

    await log_action(
        message.chat.id,
        "warn",
        target.id,
        message.from_user.id,
        reason,
    )

    await message.answer(
        f"⚠️ {mention(target)} uyarı aldı.\n"
        f"Sebep: {html.escape(reason)}\n"
        f"Aktif uyarı: <b>{count}/5</b>"
    )

    if count >= 5:
        try:
            await bot.ban_chat_member(
                message.chat.id,
                target.id,
            )
            await message.answer(
                "⛔ Kullanıcı 5 uyarıya ulaştığı için yasaklandı."
            )
        except TelegramBadRequest:
            await message.answer(
                "Kullanıcı yasaklanamadı. Bot izinlerini kontrol et."
            )


@router.message(Command("sil"))
async def delete_message_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    if not message.reply_to_message:
        await message.answer("Silinecek mesaja yanıt ver.")
        return

    await safe_delete(message.reply_to_message)
    await safe_delete(message)


@router.message(Command("sustur"))
async def mute_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        await message.answer("Yönetici yetkisi gerekli.")
        return

    target = await get_reply_target(message)

    if not target:
        return

    arguments = command_argument(message).split(maxsplit=1)
    duration = parse_duration(arguments[0]) if arguments else None

    if not duration:
        await message.answer(
            "Kullanım: <code>/sustur 10m sebep</code>\n"
            "Süre birimleri: m, h, d"
        )
        return

    reason = (
        arguments[1]
        if len(arguments) > 1
        else "Kural ihlali"
    )
    until_date = datetime.now(timezone.utc) + duration

    try:
        await bot.restrict_chat_member(
            message.chat.id,
            target.id,
            permissions=ChatPermissions(
                can_send_messages=False
            ),
            until_date=until_date,
        )

        await log_action(
            message.chat.id,
            "mute",
            target.id,
            message.from_user.id,
            reason,
        )

        await message.answer(
            f"🔇 {mention(target)} susturuldu.\n"
            f"Sebep: {html.escape(reason)}"
        )
    except TelegramBadRequest:
        await message.answer(
            "Kullanıcı susturulamadı. Bot izinlerini kontrol et."
        )


def normal_member_permissions():
    return ChatPermissions(
        can_send_messages=True,
        can_send_audios=True,
        can_send_documents=True,
        can_send_photos=True,
        can_send_videos=True,
        can_send_video_notes=True,
        can_send_voice_notes=True,
        can_send_polls=True,
        can_send_other_messages=True,
        can_add_web_page_previews=True,
        can_invite_users=True,
    )


@router.message(Command("susturac"))
async def unmute_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    target = await get_reply_target(message)

    if not target:
        return

    try:
        await bot.restrict_chat_member(
            message.chat.id,
            target.id,
            permissions=normal_member_permissions(),
        )

        await log_action(
            message.chat.id,
            "unmute",
            target.id,
            message.from_user.id,
        )

        await message.answer(
            f"🔊 {mention(target)} kullanıcısının susturması kaldırıldı."
        )
    except TelegramBadRequest:
        await message.answer("Susturma kaldırılamadı.")


@router.message(Command("at"))
async def kick_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    target = await get_reply_target(message)

    if not target:
        return

    reason = command_argument(message) or "Kural ihlali"

    try:
        await bot.ban_chat_member(message.chat.id, target.id)
        await bot.unban_chat_member(message.chat.id, target.id)

        await log_action(
            message.chat.id,
            "kick",
            target.id,
            message.from_user.id,
            reason,
        )

        await message.answer(
            f"🚪 {mention(target)} gruptan çıkarıldı."
        )
    except TelegramBadRequest:
        await message.answer("Kullanıcı gruptan çıkarılamadı.")


@router.message(Command("yasakla"))
async def ban_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    target = await get_reply_target(message)

    if not target:
        return

    reason = command_argument(message) or "Kural ihlali"

    try:
        await bot.ban_chat_member(message.chat.id, target.id)

        await log_action(
            message.chat.id,
            "ban",
            target.id,
            message.from_user.id,
            reason,
        )

        await message.answer(
            f"⛔ {mention(target)} yasaklandı.\n"
            f"Sebep: {html.escape(reason)}"
        )
    except TelegramBadRequest:
        await message.answer("Kullanıcı yasaklanamadı.")


@router.message(Command("yasakkaldir"))
async def unban_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    user_id = command_argument(message)

    if not user_id.isdigit():
        await message.answer(
            "Kullanım: <code>/yasakkaldir 123456789</code>"
        )
        return

    try:
        await bot.unban_chat_member(
            message.chat.id,
            int(user_id),
            only_if_banned=True,
        )

        await log_action(
            message.chat.id,
            "unban",
            int(user_id),
            message.from_user.id,
        )

        await message.answer("✅ Kullanıcının yasağı kaldırıldı.")
    except TelegramBadRequest:
        await message.answer("Kullanıcının yasağı kaldırılamadı.")


@router.message(Command("kelimeekle"))
async def add_word_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    word = command_argument(message).casefold().strip()

    if len(word) < 2 or len(word) > 100:
        await message.answer(
            "Kullanım: <code>/kelimeekle yasaklı kelime</code>"
        )
        return

    assert pool is not None

    await pool.execute(
        """
        INSERT INTO banned_words (chat_id, word, created_by)
        VALUES ($1, $2, $3)
        ON CONFLICT (chat_id, word) DO NOTHING
        """,
        message.chat.id,
        word,
        message.from_user.id,
    )

    await message.answer(
        f"✅ <code>{html.escape(word)}</code> filtreye eklendi."
    )


@router.message(Command("kelimesil"))
async def remove_word_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    if not await is_admin(bot, message.chat.id, message.from_user.id):
        return

    word = command_argument(message).casefold().strip()

    if not word:
        await message.answer(
            "Kullanım: <code>/kelimesil kelime</code>"
        )
        return

    assert pool is not None

    await pool.execute(
        """
        DELETE FROM banned_words
        WHERE chat_id = $1 AND word = $2
        """,
        message.chat.id,
        word,
    )

    await message.answer(
        f"✅ <code>{html.escape(word)}</code> filtreden kaldırıldı."
    )


async def start_broadcast(message: Message, state: FSMContext):
    if message.chat.type != ChatType.PRIVATE:
        await message.answer(
            "Duyuru işlemini botun özel mesajında başlat."
        )
        return

    if not await is_super(message.from_user.id):
        await message.answer("Bu işlem için yetkin bulunmuyor.")
        return

    await state.set_state(BroadcastState.waiting_content)

    await message.answer(
        "📢 Tüm aktif gruplara gönderilecek metni yaz.\n\n"
        "İptal etmek için <code>/iptal</code> kullan."
    )


@router.message(Command("duyuru"))
async def broadcast_command_handler(
    message: Message,
    state: FSMContext,
):
    await start_broadcast(message, state)


@router.callback_query(F.data == "super:broadcast")
async def broadcast_button_callback(
    callback: CallbackQuery,
    state: FSMContext,
):
    if not await is_super(callback.from_user.id):
        await callback.answer("Yetkin yok.", show_alert=True)
        return

    await state.set_state(BroadcastState.waiting_content)

    if callback.message:
        await callback.message.answer(
            "📢 Tüm aktif gruplara gönderilecek metni yaz.\n\n"
            "İptal etmek için <code>/iptal</code> kullan."
        )

    await callback.answer()


@router.message(Command("iptal"))
async def cancel_handler(message: Message, state: FSMContext):
    await state.clear()
    await message.answer("İşlem iptal edildi.")


@router.message(BroadcastState.waiting_content)
async def broadcast_content_handler(
    message: Message,
    state: FSMContext,
):
    if not message.text:
        await message.answer(
            "Bu sürüm yalnızca metin duyurularını destekliyor."
        )
        return

    content = message.text.strip()

    if len(content) > 3500:
        await message.answer(
            "Duyuru 3500 karakterden kısa olmalıdır."
        )
        return

    groups = await active_groups()

    await state.update_data(content=content)
    await state.set_state(
        BroadcastState.waiting_confirmation
    )

    await message.answer(
        "<b>📢 Duyuru ön izlemesi</b>\n\n"
        f"{html.escape(content)}\n\n"
        f"Hedef: <b>{len(groups)} aktif grup</b>",
        reply_markup=broadcast_keyboard(),
    )


@router.callback_query(
    BroadcastState.waiting_confirmation,
    F.data == "broadcast:cancel",
)
async def broadcast_cancel_callback(
    callback: CallbackQuery,
    state: FSMContext,
):
    await state.clear()

    if callback.message:
        await callback.message.edit_text("Duyuru iptal edildi.")

    await callback.answer()


@router.callback_query(
    BroadcastState.waiting_confirmation,
    F.data == "broadcast:confirm",
)
async def broadcast_confirm_callback(
    callback: CallbackQuery,
    state: FSMContext,
    bot: Bot,
):
    if not await is_super(callback.from_user.id):
        await callback.answer("Yetkin yok.", show_alert=True)
        return

    data = await state.get_data()
    content = data.get("content")

    if not content:
        await state.clear()
        await callback.answer(
            "Duyuru içeriği bulunamadı.",
            show_alert=True,
        )
        return

    groups = await active_groups()
    await state.clear()

    assert pool is not None

    broadcast_id = await pool.fetchval(
        """
        INSERT INTO broadcasts (
            creator_id,
            content,
            total_count
        )
        VALUES ($1, $2, $3)
        RETURNING id
        """,
        callback.from_user.id,
        content,
        len(groups),
    )

    if callback.message:
        await callback.message.edit_text(
            f"⏳ Duyuru gönderiliyor. Hedef: <b>{len(groups)}</b>"
        )

    success_count = 0
    failure_count = 0

    body = (
        "<b>📢 Mubio Community Duyurusu</b>\n\n"
        f"{html.escape(content)}"
    )

    for group in groups:
        try:
            await bot.send_message(group["chat_id"], body)
            success_count += 1
            await asyncio.sleep(0.08)

        except TelegramRetryAfter as error:
            await asyncio.sleep(error.retry_after + 1)

            try:
                await bot.send_message(group["chat_id"], body)
                success_count += 1
            except Exception:
                failure_count += 1

        except (TelegramForbiddenError, TelegramBadRequest):
            failure_count += 1
            await deactivate_group(group["chat_id"])

        except Exception:
            logger.exception("Duyuru gönderim hatası")
            failure_count += 1

    await pool.execute(
        """
        UPDATE broadcasts
        SET success_count = $2,
            failure_count = $3
        WHERE id = $1
        """,
        broadcast_id,
        success_count,
        failure_count,
    )

    if callback.message:
        await callback.message.edit_text(
            "<b>✅ Duyuru tamamlandı</b>\n\n"
            f"Başarılı: <b>{success_count}</b>\n"
            f"Başarısız: <b>{failure_count}</b>\n"
            f"Toplam: <b>{len(groups)}</b>"
        )


async def verification_timeout(
    bot: Bot,
    chat_id: int,
    user_id: int,
    verification_message_id: int,
):
    await asyncio.sleep(120)

    assert pool is not None

    verified = await pool.fetchval(
        """
        SELECT 1
        FROM verified_members
        WHERE chat_id = $1 AND user_id = $2
        """,
        chat_id,
        user_id,
    )

    if verified:
        return

    try:
        await bot.ban_chat_member(chat_id, user_id)
        await bot.unban_chat_member(chat_id, user_id)
        await bot.delete_message(
            chat_id,
            verification_message_id,
        )
    except Exception:
        pass


@router.message(F.new_chat_members)
async def new_members_handler(message: Message, bot: Bot):
    if message.chat.type not in GROUP_TYPES:
        return

    await register_group(
        message.chat.id,
        message.chat.title or "Adsız grup",
    )

    group = await get_group(message.chat.id)

    if not group or not group["protection_enabled"]:
        return

    for user in message.new_chat_members:
        if user.is_bot:
            continue

        await save_user(user)

        if group["verification_enabled"]:
            try:
                await bot.restrict_chat_member(
                    message.chat.id,
                    user.id,
                    permissions=ChatPermissions(
                        can_send_messages=False
                    ),
                )

                sent_message = await message.answer(
                    f"👋 Hoş geldin {mention(user)}.\n\n"
                    "Mesaj gönderebilmek için 120 saniye içinde "
                    "doğrulama düğmesine bas.",
                    reply_markup=verification_keyboard(
                        message.chat.id,
                        user.id,
                    ),
                )

                asyncio.create_task(
                    verification_timeout(
                        bot,
                        message.chat.id,
                        user.id,
                        sent_message.message_id,
                    )
                )

            except TelegramBadRequest:
                await message.answer(
                    "⚠️ Yeni üye doğrulaması uygulanamadı. "
                    "Botun kullanıcıları kısıtlama iznini kontrol et."
                )

        elif group["welcome_enabled"]:
            await message.answer(
                f"👋 Hoş geldin {mention(user)}!"
            )


@router.callback_query(F.data.startswith("verify:"))
async def verification_callback(
    callback: CallbackQuery,
    bot: Bot,
):
    try:
        _, chat_id_raw, user_id_raw = callback.data.split(":")
        chat_id = int(chat_id_raw)
        user_id = int(user_id_raw)
    except (ValueError, AttributeError):
        await callback.answer(
            "Geçersiz doğrulama isteği.",
            show_alert=True,
        )
        return

    if callback.from_user.id != user_id:
        await callback.answer(
            "Bu doğrulama düğmesi başka bir kullanıcıya ait.",
            show_alert=True,
        )
        return

    try:
        await bot.restrict_chat_member(
            chat_id,
            user_id,
            permissions=normal_member_permissions(),
        )

        assert pool is not None

        await pool.execute(
            """
            INSERT INTO verified_members (chat_id, user_id)
            VALUES ($1, $2)
            ON CONFLICT (chat_id, user_id) DO NOTHING
            """,
            chat_id,
            user_id,
        )

        if callback.message:
            await callback.message.edit_text(
                f"✅ {mention(callback.from_user)} doğrulandı."
            )
            asyncio.create_task(
                delete_later(callback.message, 8)
            )

        await callback.answer("Doğrulama başarılı.")

    except TelegramBadRequest:
        await callback.answer(
            "Doğrulama uygulanamadı. Yöneticiye haber ver.",
            show_alert=True,
        )


URL_PATTERN = re.compile(
    r"(https?://[^\s]+|www\.[^\s]+|t\.me/[^\s]+|telegram\.me/[^\s]+)",
    re.IGNORECASE,
)

ALLOWED_DOMAINS = {
    "github.com",
    "docs.python.org",
    "pypi.org",
    "core.telegram.org",
    "docs.aiogram.dev",
    "railway.com",
    "render.com",
}


def extract_domains(text: str):
    domains = []

    for value in URL_PATTERN.findall(text):
        candidate = value

        if not candidate.startswith(("http://", "https://")):
            candidate = "https://" + candidate

        try:
            domain = urlparse(candidate).hostname

            if domain:
                domains.append(
                    domain.casefold().removeprefix("www.")
                )
        except ValueError:
            pass

    return domains


def domain_allowed(domain: str) -> bool:
    return any(
        domain == allowed
        or domain.endswith("." + allowed)
        for allowed in ALLOWED_DOMAINS
    )


async def flood_detected(
    chat_id: int,
    user_id: int,
) -> bool:
    if not redis_client:
        return False

    key = f"flood:{chat_id}:{user_id}"
    current_time = time.time()

    pipeline = redis_client.pipeline()
    pipeline.zremrangebyscore(
        key,
        0,
        current_time - 8,
    )
    pipeline.zadd(
        key,
        {f"{current_time}:{time.time_ns()}": current_time},
    )
    pipeline.zcard(key)
    pipeline.expire(key, 10)

    results = await pipeline.execute()

    return int(results[2]) > 6


@router.message(
    F.chat.type.in_({ChatType.GROUP, ChatType.SUPERGROUP})
)
async def security_handler(message: Message, bot: Bot):
    if not message.from_user or message.from_user.is_bot:
        return

    await save_user(message.from_user)

    await register_group(
        message.chat.id,
        message.chat.title or "Adsız grup",
    )

    if await is_admin(
        bot,
        message.chat.id,
        message.from_user.id,
    ):
        return

    group = await get_group(message.chat.id)

    if not group or not group["protection_enabled"]:
        return

    text = (message.text or message.caption or "").strip()

    if not text:
        return

    if group["flood_enabled"]:
        try:
            detected = await flood_detected(
                message.chat.id,
                message.from_user.id,
            )

            if detected:
                await safe_delete(message)

                try:
                    until_date = (
                        datetime.now(timezone.utc)
                        + timedelta(minutes=10)
                    )

                    await bot.restrict_chat_member(
                        message.chat.id,
                        message.from_user.id,
                        permissions=ChatPermissions(
                            can_send_messages=False
                        ),
                        until_date=until_date,
                    )
                except TelegramBadRequest:
                    pass

                await log_action(
                    message.chat.id,
                    "automatic_flood_mute",
                    message.from_user.id,
                    0,
                    "6 mesaj / 8 saniye sınırı aşıldı",
                )
                return

        except Exception:
            logger.exception("Flood kontrolü başarısız")

    if group["words_enabled"]:
        assert pool is not None

        rows = await pool.fetch(
            """
            SELECT word
            FROM banned_words
            WHERE chat_id = $1
            """,
            message.chat.id,
        )

        normalized_text = text.casefold()

        matched_word = next(
            (
                row["word"]
                for row in rows
                if row["word"].casefold() in normalized_text
            ),
            None,
        )

        if matched_word:
            await safe_delete(message)

            await log_action(
                message.chat.id,
                "automatic_word_delete",
                message.from_user.id,
                0,
                f"Yasaklı kelime: {matched_word}",
            )

            warning = await message.answer(
                f"⚠️ {mention(message.from_user)}, "
                "mesajın yasaklı ifade içerdiği için silindi."
            )

            asyncio.create_task(
                delete_later(warning, 8)
            )
            return

    if group["links_enabled"]:
        domains = extract_domains(text)

        blocked_domains = [
            domain
            for domain in domains
            if not domain_allowed(domain)
        ]

        if blocked_domains:
            await safe_delete(message)

            await log_action(
                message.chat.id,
                "automatic_link_delete",
                message.from_user.id,
                0,
                "İzinsiz bağlantı: "
                + ", ".join(blocked_domains),
            )

            warning = await message.answer(
                f"🔗 {mention(message.from_user)}, "
                "izin verilmeyen bağlantı kaldırıldı."
            )

            asyncio.create_task(
                delete_later(warning, 8)
            )


async def bot_membership_handler(event: ChatMemberUpdated):
    bot_user = await event.bot.get_me()

    if event.new_chat_member.user.id != bot_user.id:
        return

    if event.new_chat_member.status in {
        ChatMemberStatus.ADMINISTRATOR,
        ChatMemberStatus.MEMBER,
    }:
        await register_group(
            event.chat.id,
            event.chat.title or "Adsız grup",
        )

    elif event.new_chat_member.status in {
        ChatMemberStatus.LEFT,
        ChatMemberStatus.KICKED,
    }:
        await deactivate_group(event.chat.id)


async def health_handler(_request):
    database_ok = False
    redis_ok = redis_client is None

    try:
        assert pool is not None
        database_ok = bool(
            await pool.fetchval("SELECT TRUE")
        )
    except Exception:
        database_ok = False

    if redis_client:
        try:
            redis_ok = bool(await redis_client.ping())
        except Exception:
            redis_ok = False

    status_code = 200 if database_ok else 503

    return web.json_response(
        {
            "status": (
                "ok"
                if status_code == 200
                else "error"
            ),
            "database": database_ok,
            "redis": redis_ok,
        },
        status=status_code,
    )


async def start_health_server():
    application = web.Application()
    application.router.add_get("/", health_handler)
    application.router.add_get("/health", health_handler)

    runner = web.AppRunner(application)
    await runner.setup()

    site = web.TCPSite(
        runner,
        "0.0.0.0",
        PORT,
    )
    await site.start()

    return runner


async def set_bot_commands(bot: Bot):
    await bot.set_my_commands(
        [
            BotCommand(
                command="start",
                description="Botu başlat",
            ),
            BotCommand(
                command="yardim",
                description="Yardım menüsü",
            ),
            BotCommand(
                command="kurallar",
                description="Topluluk kuralları",
            ),
            BotCommand(
                command="uyarilarim",
                description="Aktif uyarılarını göster",
            ),
            BotCommand(
                command="panel",
                description="Grup yönetim paneli",
            ),
            BotCommand(
                command="superpanel",
                description="Merkezî yönetim paneli",
            ),
            BotCommand(
                command="uyar",
                description="Kullanıcıyı uyar",
            ),
            BotCommand(
                command="sustur",
                description="Kullanıcıyı sustur",
            ),
            BotCommand(
                command="susturac",
                description="Susturmayı kaldır",
            ),
            BotCommand(
                command="sil",
                description="Mesajı sil",
            ),
            BotCommand(
                command="at",
                description="Kullanıcıyı gruptan çıkar",
            ),
            BotCommand(
                command="yasakla",
                description="Kullanıcıyı yasakla",
            ),
            BotCommand(
                command="duyuru",
                description="Toplu duyuru oluştur",
            ),
        ]
    )


async def main():
    global pool
    global redis_client

    pool = await asyncpg.create_pool(
        DATABASE_URL,
        min_size=1,
        max_size=10,
        command_timeout=30,
    )

    await create_tables()

    if REDIS_URL:
        try:
            redis_client = Redis.from_url(
                REDIS_URL,
                decode_responses=True,
            )
            await redis_client.ping()
            logger.info("Redis bağlantısı kuruldu.")

        except Exception:
            logger.exception(
                "Redis bağlantısı kurulamadı. "
                "Flood koruması devre dışı."
            )
            redis_client = None

    bot = Bot(
        token=BOT_TOKEN,
        default=DefaultBotProperties(
            parse_mode=ParseMode.HTML
        ),
    )

    dispatcher = Dispatcher(
        storage=MemoryStorage()
    )
    dispatcher.include_router(router)
    dispatcher.my_chat_member.register(
        bot_membership_handler
    )

    health_runner = await start_health_server()

    await set_bot_commands(bot)
    await bot.delete_webhook(
        drop_pending_updates=False
    )

    bot_info = await bot.get_me()

    logger.info(
        "Mubio Guards başlatıldı: @%s",
        bot_info.username,
    )

    try:
        await dispatcher.start_polling(
            bot,
            allowed_updates=(
                dispatcher.resolve_used_update_types()
            ),
        )
    finally:
        await bot.session.close()
        await health_runner.cleanup()

        if redis_client:
            await redis_client.aclose()

        if pool:
            await pool.close()


if __name__ == "__main__":
    asyncio.run(main())
