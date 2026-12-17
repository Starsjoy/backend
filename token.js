import 'dotenv/config';
import { Telegraf, Markup } from 'telegraf';
import pg from 'pg';
import { registerBotRelay } from './modules/botRelay/index.js';
import { upsertUserFromTelegram } from './modules/users/upsertUser.js';
import { linkReferrerOnSignup, parseReferralPayload, isBlockedReferralCode, FAKE_PROMO_WARNING } from './modules/users/referralLink.js';
import { markUserSubscribed } from './modules/users/subscription.js';
import { scheduleChannelInvite } from './modules/notifications/channelInvite.js';
import { notifyReferralStart } from './modules/notifications/referralChannel.js';
import { maybeSendDebtNotice } from './modules/notifications/debtNotice.js';
import { handleSourceStart } from './modules/sources/index.js';
import { loadSettings } from './modules/settings/index.js';
import { issueLoginLink } from './modules/webAuth/index.js';
import { parseDonatLoginPayload, peekDonatLogin, claimDonatLogin, safeReturnUrl } from './modules/donat/tgAuth.js';
import { getUserAppLanguage } from './modules/notifications/orderExpiredMessages.js';
const { Pool } = pg;

const bot = new Telegraf(process.env.BOT_TOKEN);

bot.catch((err, ctx) => {
  console.error('⚠️ Bot xatosi [' + ctx.updateType + ']:', err);
});

// ======================
// 🛡️ GLOBAL ERROR HANDLERS — Process crash oldini olish
// ======================
process.on('unhandledRejection', (reason, promise) => {
  console.error('⚠️ Unhandled Rejection at:', promise, 'reason:', reason);
  // Process'ni crash qilmaslik
});

process.on('uncaughtException', (err) => {
  console.error('⚠️ Uncaught Exception:', err);
  // Critical xatolarda log qilib davom etish
});

// PostgreSQL pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// ADMIN IDS → array
const ADMIN_IDS = process.env.ADMIN_IDS.split(',').map(id => Number(id));

// Mini app URL
const APP_URL = process.env.WEBAPP_URL;

// Majburiy obuna kanali — server.js dagi SUBSCRIPTION_CHANNEL bilan bir xil env'dan
const REQUIRED_CHANNEL = process.env.SUBSCRIPTION_CHANNEL || '@starsjoy';
const CHANNEL_URL = `https://t.me/${REQUIRED_CHANNEL.replace(/^@/, '')}`;

// Buyurtmalar kanali
const ORDERS_CHANNEL = -1003752422150;

// Broadcast state - admin xabar yuborish uchun
const broadcastState = new Map();
// { adminId: { waiting: true, type: 'text' | 'photo' } }


// ===============================
// Kanalga obuna tekshirish
// ===============================
async function isSubscribed(ctx, userId) {
  return (await subscriptionState(ctx, userId)) === true;
}

/** true | false | null (Telegram xatosi — majburiy rejimda user o'tkaziladi) */
async function subscriptionState(ctx, userId) {
  try {
    const member = await ctx.telegram.getChatMember(REQUIRED_CHANNEL, userId);
    return ['member', 'administrator', 'creator'].includes(member.status) ||
      (member.status === 'restricted' && member.is_member === true);
  } catch (err) {
    // Agar bot kanalda admin bo'lmasa yoki xatolik bo'lsa
    console.error('❌ Obuna tekshirishda xato:', err?.message || err);
    return null;
  }
}

async function forceSubscriptionOn() {
  try {
    return Boolean((await loadSettings(pool)).force_subscription);
  } catch {
    return false;
  }
}

const FORCE_SUB_URL = `https://t.me/${REQUIRED_CHANNEL.replace(/^@/, '')}`;

function getForceSubText() {
  return `
🇺🇿 *Botdan foydalanish uchun rasmiy kanalimizga obuna bo'ling*, so'ng "✅ Tekshirish" tugmasini bosing.

🇷🇺 *Чтобы пользоваться ботом, подпишитесь на наш официальный канал*, затем нажмите "✅ Tekshirish".

🇬🇧 *To use the bot, subscribe to our official channel*, then tap "✅ Tekshirish".
`;
}

function getForceSubKeyboard() {
  return Markup.inlineKeyboard([
    [Markup.button.url("📢 Obuna bo'lish / Подписаться", FORCE_SUB_URL)],
    [Markup.button.callback('✅ Tekshirish', 'check_subscription')]
  ]);
}

function getSubscribeText() {
  return `
📢 *Botdan foydalanish uchun kanalimizga obuna bo'ling!*

✅ Quyidagi tugma orqali kanalga obuna bo'ling
🔄 So'ng *"Tekshirish"* tugmasini bosing
`;
}

function getSubscribeKeyboard() {
  return Markup.inlineKeyboard([
    [Markup.button.url('📢 Kanalga obuna bo\'lish', CHANNEL_URL)],
    [Markup.button.callback('✅ Tekshirish', 'check_subscription')]
  ]);
}


// ===============================
// CHIROYLI START XABARI
// ===============================
// Sayt rejimida (web_handoff) matnda "xarid qiling" yo'q: bot do'kon emas, saytga yo'naltiradi
function getSiteStartText() {
  return `
🇺🇿 StarsJoy xizmatlari saytimizda. *Davom etish uchun START tugmasini bosing.*

🇷🇺 Сервисы StarsJoy работают на нашем сайте. *Нажмите START, чтобы продолжить.*

🇬🇧 StarsJoy services are on our website. *Tap START to continue.*
`;
}

async function startTextFor() {
  return (await webHandoffOn()) ? getSiteStartText() : getStartText();
}

function getStartText() {
  return `
🇺🇿 Telegram Stars, Premium va Gift’larni tez va xavfsiz xarid qiling. *Boshlash uchun START tugmasini bosing*

🇷🇺 Покупайте Telegram Stars, Premium и подарки быстро и безопасно. *Нажмите START, чтобы начать*

🇬🇧 Buy Telegram Stars, Premium and Gifts quickly and securely. *Tap START to get started*
`;
}


// ===============================
// ADMIN START XABARI
// ===============================
function getAdminText(name) {
  return `
👑 *Admin panelga xush kelibsiz, ${name}!*

Quyida boshqaruv paneliga o‘tishingiz mumkin:
`;
}


// ===============================
// Oddiy user uchun start klaviaturasi: START, Premium, Stars
// ===============================
const MINI_APP_URL = "https://vitahealth.uz";
// Uchala tugma ham Mini App bosh sahifasini ochadi (foydalanuvchi qarori)
// "Xarid saytda" (web_handoff) yoqilgan bo'lsa: tugmalar Mini App emas, saytni (app.starsjoy.uz) ochadi.
const WEB_URL = process.env.WEB_APP_URL || 'https://app.starsjoy.uz';
const BOT_LINK_TTL_MIN = 24 * 60; // bot xabaridagi kirish havolasi: 24 soat, bir martalik

/** Bot javobi tili: ilovada tanlangan til (ru yoki uz). Telegram sozlamasi emas, inglizcha yo'q. */
async function botLang(userId) {
  try {
    return (await getUserAppLanguage(pool, userId)) === 'ru' ? 'ru' : 'uz';
  } catch {
    return 'uz';
  }
}

async function webHandoffOn() {
  try {
    return Boolean((await loadSettings(pool)).web_handoff);
  } catch (err) {
    console.error('❌ web_handoff sozlamasi:', err.message);
    return false;
  }
}

/** Saytga kirish havolasi (mijoz darhol kirgan holda ochiladi). Xato bo'lsa oddiy sayt manzili. */
async function siteLink(from, path = '/') {
  try {
    return await issueLoginLink(pool, from, { path, ttlMinutes: BOT_LINK_TTL_MIN, webUrl: WEB_URL });
  } catch (err) {
    console.error('❌ Kirish havolasi:', err.message);
    return `${WEB_URL}${path === '/' ? '' : path}`;
  }
}

/** START klaviaturasi: sozlamaga qarab sayt yoki Mini App */
async function startKeyboardFor(from) {
  if (!(await webHandoffOn())) return getStartKeyboard();
  const [home, premium, stars] = await Promise.all([
    siteLink(from, '/'),
    siteLink(from, '/premium'),
    siteLink(from, '/stars'),
  ]);
  return Markup.inlineKeyboard([
    [Markup.button.url('START', home)],
    [Markup.button.url('Premium 💎', premium)],
    [Markup.button.url('Stars ⭐', stars)],
  ]);
}

/**
 * Menyu tugmasi (chat pastidagi chap tugma): sayt rejimida buyruqlar ro'yxati (/start), aks holda Mini App.
 * Menyu tugmasiga oddiy havola qo'yib bo'lmaydi (Telegram faqat buyruqlar yoki Mini App'ga ruxsat beradi).
 */
let lastMenuMode = null;
async function syncMenuButton() {
  const mode = (await webHandoffOn()) ? 'site' : 'app';
  if (mode === lastMenuMode) return;
  try {
    if (mode === 'site') {
      const cmds = await bot.telegram.getMyCommands().catch(() => []);
      const need = [
        { command: 'start', description: "Saytga o'tish" },
        { command: 'paysupport', description: "To'lov bo'yicha yordam" },
      ].filter((n) => !cmds.some((c) => c.command === n.command));
      if (need.length) await bot.telegram.setMyCommands([...cmds, ...need]);
      await bot.telegram.setChatMenuButton({ menuButton: { type: 'commands' } });
    } else {
      await bot.telegram.setChatMenuButton({
        menuButton: { type: 'web_app', text: 'START', web_app: { url: `${MINI_APP_URL}/` } },
      });
    }
    lastMenuMode = mode;
    console.log(`🔘 Menyu tugmasi: ${mode === 'site' ? "buyruqlar (sayt rejimi)" : 'Mini App'}`);
  } catch (err) {
    console.error('❌ Menyu tugmasi:', err.message);
  }
}

function getStartKeyboard() {
  return Markup.inlineKeyboard([
    [Markup.button.webApp("START", `${MINI_APP_URL}/`)],
    [Markup.button.webApp("Premium 💎", `${MINI_APP_URL}/`)],
    [Markup.button.webApp("Stars ⭐", `${MINI_APP_URL}/`)],
  ]);
}


// ===============================
// Xavfsiz reply funksiyasi
// ===============================
async function safeReply(ctx, text, keyboard) {
  try {
    await ctx.replyWithMarkdown(text, keyboard);
  } catch (err) {
    // 403 — user botni block qilgan
    if (err?.response?.error_code === 403) {
      console.log(`❌ User ${ctx.from?.id} botni block qilgan ➝ skip`);
      return;
    }

    console.error("❌ Reply error:", err);
  }
}


// ===============================
// /start komandasi
// ===============================
bot.start(async (ctx) => {
  const userId = ctx.from.id;
  const fullName = ctx.from.first_name;
  const username = ctx.from.username || `user_${userId}`; // Username bo'lmasa user_id ishlatiladi
  const language = ctx.from.language_code || 'uz';
  const startPayload = ctx.payload ?? ctx.startPayload;
  // Bloklangan referal havola ("tekin Stars" deb tarqatilgan) bilan kelganmi
  const blockedRef = isBlockedReferralCode(parseReferralPayload(startPayload));

  try {
    const { created, username: savedUsername } = await upsertUserFromTelegram(pool, {
      userId,
      fullName,
      username,
      language,
    });
    // Reklama manbasi (t.me/StarsjoyBot?start=uzbektype) — fonda, start javobini kutdirmaydi
    handleSourceStart(pool, bot, {
      payload: startPayload,
      userId,
      username: savedUsername || username,
      name: fullName,
      created,
    });
    if (created) {
      console.log(
        `👤 Bot orqali yangi user ro'yxatdan o'tdi: ${userId} (${savedUsername || fullName})`
      );
      // Referal havolasi (t.me/StarsjoyBot?start=ref_<kod>) — faqat YANGI userni bog'laymiz
      const referralCode = parseReferralPayload(startPayload);
      if (referralCode) {
        const referrer = await linkReferrerOnSignup(pool, {
          userId,
          username: savedUsername,
          referralCode,
        }).catch((err) => {
          console.error("❌ Referal bog'lashda xato:", err.message);
          return null;
        });
        if (referrer) {
          console.log(`🔗 Referal bog'landi (bot): ${savedUsername} -> ${referrer}`);
          notifyReferralStart(bot, { referrerUsername: referrer, friendUsername: savedUsername, friendId: userId });
        }
      }
    }
  } catch (err) {
    console.error("❌ Userni DB ga yozishda xato:", err.message || err);
  }

  // Donat sayti (starsjoy.uz/donat): "Telegram orqali kirish" — avval tasdiqlash tugmasi
  // (begona odam yuborgan havola bilan bexosdan kirib qolmaslik uchun)
  const donatRid = parseDonatLoginPayload(startPayload);
  if (donatRid) {
    const req = await peekDonatLogin(pool, donatRid).catch(() => null);
    const ru = req?.lang === 'ru' || (!req && (await botLang(userId)) === 'ru');
    if (!req) {
      return await safeReply(ctx, ru ? 'Ссылка для входа устарела. Вернитесь на сайт и нажмите «Купить» ещё раз.' : "Kirish havolasi eskirgan. Saytga qaytib, «Sotib olish»ni qayta bosing.");
    }
    return await safeReply(
      ctx,
      ru
        ? 'Вход на сайт StarsJoy для покупки доната.\n\nНажмите «Подтвердить», если это вы сейчас покупаете на сайте. После оплаты код и статус заказа придут сюда.'
        : "Donat xaridi uchun StarsJoy saytiga kirish.\n\nHozir saytda xarid qilayotgan bo'lsangiz «Tasdiqlash»ni bosing. To'lovdan keyin kod va buyurtma holati shu yerga keladi.",
      Markup.inlineKeyboard([[Markup.button.callback(ru ? '✅ Подтвердить' : '✅ Tasdiqlash', `dlok_${donatRid}`)]])
    );
  }

  // Saytdagi "Telegram orqali kirish" (t.me/StarsjoyBot?start=login): yangi kirish havolasi
  // login_stars, login_premium ... — kirishdan keyin o'sha sahifaga qaytadi
  const LOGIN_PAGES = { stars: '/stars', premium: '/premium', gift: '/gift', history: '/history', profile: '/profile', bonus: '/bonus' };
  if (startPayload === 'login' || /^login_[a-z]+$/.test(startPayload || '')) {
    const link = await siteLink(ctx.from, LOGIN_PAGES[String(startPayload).slice(6)] || '/');
    const ru = (await botLang(userId)) === 'ru';
    return await safeReply(
      ctx,
      ru ? 'Нажмите кнопку, чтобы войти на сайт StarsJoy. Ссылка одноразовая.' : "StarsJoy saytiga kirish uchun tugmani bosing. Havola bir martalik.",
      Markup.inlineKeyboard([[Markup.button.url(ru ? 'Войти на сайт' : 'Saytga kirish', link)]])
    );
  }

  // ADMIN — obuna talab qilinmaydi
  if (ADMIN_IDS.includes(userId)) {
    return await safeReply(
      ctx,
      getAdminText(fullName),
      Markup.inlineKeyboard([
        [
          Markup.button.webApp("Admin panel", `${APP_URL}/starsadmin`)
        ],
        [
          Markup.button.callback("Xabar yuborish", "broadcast_start")
        ]
      ])
    );
  }

  // Soxta "tekin Stars" havolasi bilan kelgan — avval halol ogohlantirish (3 tilda)
  if (blockedRef) {
    await safeReply(ctx, FAKE_PROMO_WARNING);
  }

  // Majburiy obuna (admin switch) — kanalda bo'lmasa avval obuna xabari
  if (await forceSubscriptionOn()) {
    const state = await subscriptionState(ctx, userId);
    if (state === false) {
      return await safeReply(ctx, getForceSubText(), getForceSubKeyboard());
    }
    // null — Telegram xatosi: savdo to'xtamasin, START ko'rsatiladi
  }

  // Obuna bo'lgan (yoki majburiy rejim o'chiq) — START
  await safeReply(ctx, await startTextFor(), await startKeyboardFor(ctx.from));

  // Kutib turgan qarz eslatmasi (faqat ro'yxatdagi userlar, bir marta)
  maybeSendDebtNotice(pool, bot, userId).catch(() => {});

  // Kanalda bo'lsa — belgilaymiz (missiya/referal hisobi); bo'lmasa — ixtiyoriy taklif
  // 1 soatdan keyin, userning tilida (server.js dagi navbat job'i yuboradi)
  const subscribed = await isSubscribed(ctx, userId);
  if (subscribed) {
    await markUserSubscribed(pool, userId).catch((err) =>
      console.error("❌ Obunani belgilashda xato:", err.message)
    );
  } else if (!blockedRef) {
    // Soxta havola bilan kelganlarga kanal taklifi yuborilmaydi (spam/scam shikoyati xavfi)
    await scheduleChannelInvite(pool, userId).catch((err) =>
      console.error("❌ Kanal taklifini rejalashtirishda xato:", err.message)
    );
  }
});


// ===============================
// /paysupport — Telegram qoidasi (Bot Developer Terms 6.2.1): to'lov bo'yicha yordam
// ===============================
bot.command('paysupport', async (ctx) => {
  const ru = (await botLang(ctx.from.id)) === 'ru';
  const text = ru
    ? "По вопросам оплаты пишите в @StarsjoySupport: пришлите чек и ваш username."
    : "To'lov bo'yicha savol yoki muammo bo'lsa, @StarsjoySupport ga yozing: to'lov cheki va username'ingizni yuboring.";
  try {
    await ctx.reply(text);
  } catch (err) {
    if (err?.response?.error_code !== 403) console.error('❌ /paysupport:', err.message);
  }
});


// ===============================
// "Tekshirish" tugmasi callback
// ===============================
// Donat sayti kirishini tasdiqlash (start=dl_<rid> dan keyin)
bot.action(/^dlok_([A-Za-z0-9_-]{20,32})$/, async (ctx) => {
  try {
    const req = await claimDonatLogin(pool, ctx.match[1], ctx.from);
    const ru = req ? req.lang === 'ru' : (await botLang(ctx.from.id)) === 'ru';
    await ctx.answerCbQuery(req ? (ru ? 'Готово' : 'Tayyor') : (ru ? 'Ссылка устарела' : 'Havola eskirgan')).catch(() => {});
    const back = req ? safeReturnUrl(req.return_url, ['starsjoy.uz']) : null;
    const text = req
      ? (ru ? '✅ Вы вошли. Вернитесь на сайт, покупка продолжится автоматически.' : "✅ Kirdingiz. Saytga qayting, xarid o'zi davom etadi.")
      : (ru ? 'Ссылка для входа устарела. Вернитесь на сайт и нажмите «Купить» ещё раз.' : "Kirish havolasi eskirgan. Saytga qaytib, «Sotib olish»ni qayta bosing.");
    await ctx.editMessageText(text, back ? Markup.inlineKeyboard([[Markup.button.url(ru ? 'Вернуться на сайт' : 'Saytga qaytish', back)]]) : undefined).catch(() => ctx.reply(text).catch(() => {}));
  } catch (err) {
    console.error('❌ Donat kirish tasdig\'i:', err.message);
    await ctx.answerCbQuery('Xato').catch(() => {});
  }
});

bot.action('check_subscription', async (ctx) => {
  const userId = ctx.from.id;
  const fullName = ctx.from.first_name;

  const subscribed = await isSubscribed(ctx, userId);

  if (!subscribed) {
    try {
      await ctx.answerCbQuery('❌ Siz hali kanalga obuna bo\'lmagansiz!', { show_alert: true });
    } catch (e) {}
    return;
  }

  // Obuna bo'lgan — belgilash (umumiy modul: referral_requests + total_referrals, faqat birinchi marta)
  await markUserSubscribed(pool, userId).catch((err) =>
    console.error('❌ Obunani belgilashda xato:', err.message)
  );

  // Eski xabarni o'chirish
  try {
    await ctx.deleteMessage();
  } catch (e) {}

  await safeReply(ctx, await startTextFor(), await startKeyboardFor(ctx.from));

  try {
    await ctx.answerCbQuery('✅ Obuna tasdiqlandi!');
  } catch (e) {}
});


// ===============================
// 📢 BROADCAST TIZIMI
// ===============================

// Broadcast boshlash tugmasi
bot.action('broadcast_start', async (ctx) => {
  const userId = ctx.from.id;
  
  if (!ADMIN_IDS.includes(userId)) {
    return await ctx.answerCbQuery('❌ Ruxsat yo\'q', { show_alert: true });
  }

  await ctx.answerCbQuery();
  
  await ctx.reply(
    `📢 *Broadcast xabar yuborish*

Qanday turdagi xabar yubormoqchisiz?`,
    {
      parse_mode: 'Markdown',
      reply_markup: {
        inline_keyboard: [
          [
            { text: '📝 Faqat matn', callback_data: 'broadcast_text' },
            { text: '🖼 Rasm + matn', callback_data: 'broadcast_photo' }
          ],
          [
            { text: '❌ Bekor qilish', callback_data: 'broadcast_cancel' }
          ]
        ]
      }
    }
  );
});

// Faqat matn yuborish
bot.action('broadcast_text', async (ctx) => {
  const userId = ctx.from.id;
  
  if (!ADMIN_IDS.includes(userId)) return;

  await ctx.answerCbQuery();
  broadcastState.set(userId, { waiting: true, type: 'text' });
  
  await ctx.editMessageText(
    `📝 *Matn xabarni yuboring*

Barcha foydalanuvchilarga yuboriladigan matnni yozing:

_HTML formatda yozishingiz mumkin: <b>qalin</b>, <i>kursiv</i>, <a href="link">havola</a>_`,
    { parse_mode: 'Markdown' }
  );
});

// Rasm + matn yuborish
bot.action('broadcast_photo', async (ctx) => {
  const userId = ctx.from.id;
  
  if (!ADMIN_IDS.includes(userId)) return;

  await ctx.answerCbQuery();
  broadcastState.set(userId, { waiting: true, type: 'photo' });
  
  await ctx.editMessageText(
    `🖼 *Rasm va matn yuboring*

Rasm yuboring va caption (izoh) qo'shing.

_Caption HTML formatda bo'lishi mumkin_`,
    { parse_mode: 'Markdown' }
  );
});

// Bekor qilish
bot.action('broadcast_cancel', async (ctx) => {
  const userId = ctx.from.id;
  
  broadcastState.delete(userId);
  await ctx.answerCbQuery('❌ Bekor qilindi');
  await ctx.deleteMessage();
});

// Broadcast tasdiqlash
bot.action(/^broadcast_confirm_(.+)$/, async (ctx) => {
  const userId = ctx.from.id;

  // Defined before the try (closes over ctx only, cannot itself throw) so the
  // catch block below can always call it successfully, no matter which line
  // inside the try below actually threw.
  const updateBroadcastMessage = async (text, extra = {}) => {
    const isMediaMessage = Boolean(
      ctx.callbackQuery?.message?.photo ||
      ctx.callbackQuery?.message?.video ||
      ctx.callbackQuery?.message?.document
    );

    try {
      if (isMediaMessage) {
        return await ctx.editMessageCaption(text, extra);
      }
      return await ctx.editMessageText(text, extra);
    } catch (editErr) {
      const description = editErr?.response?.description || editErr?.message || '';

      // If original message type doesn't match edit method, fallback safely.
      if (description.includes('there is no text in the message to edit')) {
        try {
          return await ctx.editMessageCaption(text, extra);
        } catch (_) {
          return await ctx.reply(text, extra);
        }
      }

      if (description.includes('there is no caption in the message to edit')) {
        try {
          return await ctx.editMessageText(text, extra);
        } catch (_) {
          return await ctx.reply(text, extra);
        }
      }

      if (description.includes('message is not modified')) {
        return;
      }

      return await ctx.reply(text, extra);
    }
  };

  try {
    if (!ADMIN_IDS.includes(userId)) return;

    const data = ctx.match[1];
    const state = broadcastState.get(userId);

    if (!state || !state.message) {
      return await ctx.answerCbQuery('❌ Xabar topilmadi', { show_alert: true });
    }

    await ctx.answerCbQuery('⏳ Yuborilmoqda...');
    await updateBroadcastMessage('⏳ *Broadcast boshlanmoqda...*', { parse_mode: 'Markdown' });

    // Barcha user_id larni olish
    const result = await pool.query("SELECT user_id FROM users WHERE user_id IS NOT NULL AND user_id != ''");
    const userIds = result.rows.map(r => String(r.user_id)).filter(id => id && id.length > 0);
    
    if (userIds.length === 0) {
      await updateBroadcastMessage('❌ Foydalanuvchilar topilmadi');
      broadcastState.delete(userId);
      return;
    }
    
    let sent = 0;
    let failed = 0;
    const total = userIds.length;

    console.log(`📢 Broadcast boshlanmoqda: ${total} ta userga | Admin: ${userId}`);

    // Batch yuborish (10 ta parallel)
    const BATCH_SIZE = 10;
    for (let i = 0; i < userIds.length; i += BATCH_SIZE) {
      const batch = userIds.slice(i, i + BATCH_SIZE);
      
      await Promise.all(batch.map(async (uid) => {
        try {
          if (state.type === 'photo' && state.photoId) {
            await bot.telegram.sendPhoto(uid, state.photoId, {
              caption: state.message,
              parse_mode: 'HTML'
            });
          } else {
            await bot.telegram.sendMessage(uid, state.message, {
              parse_mode: 'HTML',
              disable_web_page_preview: false
            });
          }
          sent++;
        } catch (err) {
          failed++;
          // 403 = blocked, 400 = chat not found — normal
          if (err?.response?.error_code !== 403 && err?.response?.error_code !== 400) {
            console.log(`Broadcast error to ${uid}:`, err.message);
          }
        }
      }));

      // Telegram limitlaridan qochish uchun kichik pauza
      if (i + BATCH_SIZE < userIds.length) {
        await new Promise(r => setTimeout(r, 100));
      }
    }

    broadcastState.delete(userId);

    await updateBroadcastMessage(
      `✅ *Broadcast yakunlandi!*

📊 *Statistika:*
├ Jami: ${total} ta user
├ ✅ Yuborildi: ${sent} ta
└ ❌ Xato: ${failed} ta`,
      { parse_mode: 'Markdown' }
    );

    console.log(`📢 BROADCAST: Admin ${userId} — ${sent}/${total} yuborildi`);

  } catch (err) {
    console.error('Broadcast error:', err);
    await updateBroadcastMessage('❌ Broadcast xatolik: ' + err.message);
    broadcastState.delete(userId);
  }
});

// Broadcast bekor qilish (tasdiqlash oynasida)
bot.action('broadcast_reject', async (ctx) => {
  const userId = ctx.from.id;
  
  broadcastState.delete(userId);
  await ctx.answerCbQuery('❌ Bekor qilindi');
  await ctx.deleteMessage();
});

// Mijoz ↔ egasi relay va agent qoralamalari tasdig'i (broadcast handler'laridan OLDIN)
registerBotRelay(bot, { pool, botName: '@StarsjoyBot', adminIds: ADMIN_IDS, isBusy: (id) => Boolean(broadcastState.get(id)?.waiting) });

// Admin xabar yozganda (matn)
bot.on('text', async (ctx) => {
  try {
    const userId = ctx.from.id;
    const state = broadcastState.get(userId);
    
    if (!state || !state.waiting || !ADMIN_IDS.includes(userId)) return;
    
    if (state.type === 'text') {
      const messageText = ctx.message.text;
      
      // Xabarni saqlash
      state.message = messageText;
      state.waiting = false;
      broadcastState.set(userId, state);

      // Tasdiqlash so'rash (parse_mode yo'q - user xabarida maxsus belgilar bo'lishi mumkin)
      await ctx.reply(
        `📋 Xabar tayyor:

${messageText}

━━━━━━━━━━━━━━
Barcha foydalanuvchilarga yuborilsinmi?`,
        {
          reply_markup: {
            inline_keyboard: [
              [
                { text: '✅ Yuborish', callback_data: 'broadcast_confirm_text' },
                { text: '❌ Bekor', callback_data: 'broadcast_reject' }
              ]
            ]
          }
      }
    );
    }
  } catch (err) {
    console.error('❌ Broadcast text handler error:', err);
  }
});

// Admin rasm yuborganda
bot.on('photo', async (ctx) => {
  try {
    const userId = ctx.from.id;
    const state = broadcastState.get(userId);
    
    if (!state || !state.waiting || state.type !== 'photo' || !ADMIN_IDS.includes(userId)) return;
    
    const photo = ctx.message.photo;
    const photoId = photo[photo.length - 1].file_id; // Eng yuqori sifatli
  const caption = ctx.message.caption || '';
  
  // Xabarni saqlash
  state.photoId = photoId;
  state.message = caption;
  state.waiting = false;
  broadcastState.set(userId, state);

  // Tasdiqlash so'rash (parse_mode yo'q - user caption'ida maxsus belgilar bo'lishi mumkin)
  await ctx.replyWithPhoto(photoId, {
    caption: `📋 Rasm tayyor!

${caption ? `Caption: ${caption}` : '(Caption yo\'q)'}

━━━━━━━━━━━━━━
Barcha foydalanuvchilarga yuborilsinmi?`,
    reply_markup: {
      inline_keyboard: [
        [
          { text: '✅ Yuborish', callback_data: 'broadcast_confirm_photo' },
          { text: '❌ Bekor', callback_data: 'broadcast_reject' }
        ]
      ]
    }
  });
  } catch (err) {
    console.error('❌ Broadcast photo handler error:', err);
  }
});


// Bot kanal/guruhga qo'shilganda chat ID'ni logga yozadi (manba kanallari ID'sini topish uchun)
bot.on('my_chat_member', (ctx, next) => {
  const chat = ctx.myChatMember?.chat;
  const status = ctx.myChatMember?.new_chat_member?.status;
  if (chat) console.log(`📌 Bot holati o'zgardi: "${chat.title || chat.username || ''}" id=${chat.id} type=${chat.type} status=${status}`);
  // Botni blokdan chiqargan bo'lsa — kutib turgan qarz eslatmasi (faqat ro'yxatdagi userlar)
  if (chat?.type === "private" && status === "member") {
    maybeSendDebtNotice(pool, bot, chat.id).catch(() => {});
  }
  return next();
});


// ===============================
// Botni ishga tushirish
// ===============================
// Telegram'ga ulanib bo'lmasa (tarmoq/IPv6 timeout) bot jimgina to'xtab qolmasin: qayta urinadi.
// Avval xato logga yozilib jarayon exit 0 bilan tugardi va main.js uni qayta ishga tushirmasdi.
let launchAttempt = 0;
function launchBot() {
  launchAttempt += 1;
  bot.launch()
    .then(() => console.log("🚀 Bot ishlayapti..."))
    .catch((err) => {
      const wait = Math.min(60000, 5000 * launchAttempt);
      console.error(`Bot launch error (urinish ${launchAttempt}), ${wait / 1000}s dan keyin qayta:`, err?.code || err?.message || err);
      setTimeout(launchBot, wait);
    });
}
launchBot();

// Menyu tugmasini "Xarid saytda" sozlamasiga moslab turish (admin panelda almashtirilsa 1 daqiqada)
setTimeout(() => syncMenuButton().catch(() => {}), 5000);
setInterval(() => syncMenuButton().catch(() => {}), 60_000);
