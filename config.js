/* ============================================================
   НАСТРОЙКИ САЙТА
   Меняйте только этот файл — он общий для всех страниц.
   ============================================================ */

/* --- 1. Контакты и ссылки ---------------------------------- */
const SITE = {
  name: "Богдан Ходыкин",                              // имя (раздел «Обо мне»)
  flUrl: "https://www.fl.ru/users/bogdanxodykin20",   // профиль на FL.ru (ссылка в шапке и контактах)
  telegramUrl: "https://t.me/asssdqwe173",            // ссылка на Telegram
  telegramHandle: "@asssdqwe173",                     // ник для отображения
  email: "bogdan.xodykin.n2@mail.ru",                 // почта
};

/* --- 2. Цены для калькулятора ------------------------------
   base   — стартовая цена, ₽
   days   — стартовый срок, дней
   levels — надбавка за сложность (mult) и доп. дни (extraDays)
   ------------------------------------------------------------ */
const PRICING = {
  urgentMult: 1.4,       // множитель цены за срочность
  urgentDayFactor: 0.6,  // во сколько раз сокращается срок при срочности
  types: {
    web: {
      label: "Сайт или лендинг",
      base: 3000,
      days: 2,
      levels: {
        basic:    { label: "Простой",  mult: 1,   extraDays: 0 },
        standard: { label: "Стандарт", mult: 1.6, extraDays: 2 },
        pro:      { label: "Максимум", mult: 2.4, extraDays: 4 },
      },
    },
    bot: {
      label: "Telegram-бот",
      base: 3000,
      days: 2,
      levels: {
        basic:    { label: "Простой",  mult: 1,   extraDays: 0 },
        standard: { label: "Стандарт", mult: 1.6, extraDays: 2 },
        pro:      { label: "Максимум", mult: 2.4, extraDays: 4 },
      },
    },
    code: {
      label: "Скрипт или автоматизация",
      base: 1000,
      days: 1,
      levels: {
        basic:    { label: "Простой",  mult: 1,   extraDays: 0 },
        standard: { label: "Стандарт", mult: 1.8, extraDays: 1 },
        pro:      { label: "Максимум", mult: 3,   extraDays: 3 },
      },
    },
  },
};

/* --- 3. Портфолио -------------------------------------------
   category: "web" (Сайты) | "code" (Программирование) | "bot" (Telegram-боты)
   status:   "ready" — работа готова, есть ссылка
             "open"  — карточка-приглашение («здесь может быть ваш проект»)
   image:    необязательно. Путь к скриншоту, например "assets/work-1.jpg".
             Если не указан — рисуется аккуратная заглушка-мокап.
   link:     ссылка на работу. Можно указать "telegram" или "email" —
             подставится контакт из SITE.
   ------------------------------------------------------------ */
const PROJECTS = [
  {
    category: "web",
    status: "ready",
    title: "Сайт-портфолио фрилансера",
    description:
      "Многостраничный сайт-портфолио: главная, услуги с калькулятором стоимости, работы, обо мне, контакты и политика конфиденциальности. Свёрстан с нуля на HTML, CSS и JavaScript, без конструкторов и сборки.",
    tags: ["HTML", "CSS", "JavaScript"],
    link: "index.html",
    linkText: "Открыть сайт",
  },
  {
    category: "code",
    status: "ready",
    title: "Калькулятор стоимости заказа",
    description:
      "Интерактивный расчёт ориентировочной цены и срока: тип задачи, сложность и срочность. Умеет собрать готовую заявку и скопировать её в буфер обмена.",
    tags: ["JavaScript", "Логика", "UI"],
    link: "services.html#calculator",
    linkText: "Попробовать",
  },
  {
    category: "bot",
    status: "open",
    title: "Здесь может быть ваш проект",
    description:
      "Свободное место для нового кейса. Расскажите о задаче — сделаю Telegram-бота, сайт или скрипт, и эта карточка превратится в пример готовой работы.",
    tags: ["Telegram", "aiogram", "Python"],
    link: "telegram",
    linkText: "Обсудить задачу",
  },
];
