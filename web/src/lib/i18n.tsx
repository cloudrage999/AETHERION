import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

// Localization (CAP-UXW-004). Strings are keyed by their English text, so an untranslated
// string falls back to English instead of showing a key. Persian switches the document to
// right-to-left; layout uses logical (start/end) properties so it mirrors correctly.

export type Locale = "en" | "fa";
export const LOCALES: { id: Locale; label: string; dir: "ltr" | "rtl" }[] = [
  { id: "en", label: "English", dir: "ltr" },
  { id: "fa", label: "فارسی", dir: "rtl" },
];

const fa: Record<string, string> = {
  // navigation
  Operate: "عملیات", Build: "ساخت", Understand: "شناخت", Trust: "اعتماد", Platform: "پلتفرم",
  "Command Center": "مرکز فرماندهی", Changes: "تغییرات", Environments: "محیط‌ها", Delivery: "تحویل",
  "Code quality": "کیفیت کد", "Remote access": "دسترسی از راه دور", Forecasts: "پیش‌بینی‌ها",
  "Engineering memory": "حافظهٔ مهندسی", "Developer portal": "درگاه توسعه‌دهندگان", Workflows: "گردش‌کارها",
  Blueprints: "الگوها", Resources: "منابع", "Costs & Budgets": "هزینه‌ها و بودجه‌ها", "Backups & Recovery": "پشتیبان‌گیری و بازیابی",
  "Disaster Recovery": "بازیابی از فاجعه", "Data Migrations": "مهاجرت داده", "Incidents & Reliability": "رخدادها و پایایی",
  Compliance: "انطباق", "Supply Chain": "زنجیرهٔ تأمین", "Resource Graph": "گراف منابع", Inventory: "موجودی",
  Connections: "اتصال‌ها", Governance: "حاکمیت", Evidence: "شواهد", "Audit Log": "گزارش ممیزی", Providers: "ارائه‌دهندگان",
  "Capability Catalog": "کاتالوگ قابلیت‌ها", Settings: "تنظیمات",
  "Needs attention": "نیازمند توجه", Work: "کارها", "On-call & Runbooks": "کشیک و دستورالعمل‌ها", "Change policies": "سیاست‌های تغییر",
  Transfers: "انتقال فایل", Failover: "جابه‌جایی به پشتیبان", Workspaces: "فضاهای کاری", "AI gateway": "درگاه هوش مصنوعی", Lineage: "تبار داده", "Edge agents": "عامل‌های لبه",
  "How do you sign in?": "چگونه وارد می‌شوید؟", "Company directory": "فهرست کاربران سازمان", "User name": "نام کاربری",
  // shell
  "Search entities, jump to…": "جست‌وجوی موجودیت‌ها، رفتن به…", "Sign out": "خروج", Live: "زنده", Connecting: "در حال اتصال",
  Offline: "قطع", "AI off": "هوش مصنوعی خاموش", Language: "زبان", "Loading…": "در حال بارگذاری…",
  // login
  "Sign in": "ورود", "Sign in to AETHERION": "ورود به AETHERION", Email: "ایمیل", Password: "گذرواژه", Organization: "سازمان",
  Token: "توکن", "Graph-native platform control plane": "صفحهٔ کنترل پلتفرم مبتنی بر گراف", "Email & password": "ایمیل و گذرواژه",
  "Code from your authenticator app, or a recovery code": "کد برنامهٔ احراز هویت یا یک کد بازیابی",
  "Single sign-on": "ورود یکپارچه", "API token": "توکن API", "Keep me signed in on this device": "در این دستگاه وارد بمانم",
  "Control plane unreachable": "صفحهٔ کنترل در دسترس نیست",
  // command center
  "Live state of your platform: what exists, what is changing, and whether you can prove it.":
    "وضعیت زندهٔ پلتفرم شما: چه چیزی وجود دارد، چه چیزی در حال تغییر است و آیا می‌توانید آن را اثبات کنید.",
  "Connect system": "اتصال سامانه", "Request change": "درخواست تغییر", Entities: "موجودیت‌ها", Relationships: "روابط",
  "Awaiting approval": "در انتظار تأیید", "Verified changes": "تغییرات تأییدشده", Unsuccessful: "ناموفق",
  "Recent changes": "تغییرات اخیر", "View all": "مشاهدهٔ همه", types: "نوع", "in the resource graph": "در گراف منابع",
  "changes need a decision": "تغییر نیازمند تصمیم", "failed, denied or unverified": "ناموفق، ردشده یا تأییدنشده", "in flight": "در جریان",
  // needs attention
  "Your decisions": "تصمیم‌های شما", "Failed or uncertain": "ناموفق یا نامشخص", "Waiting for others": "در انتظار دیگران",
  "Nothing needs your attention": "چیزی نیازمند توجه شما نیست",
  "What waits for you, what went wrong, and what others still have to decide.": "آنچه در انتظار شماست، آنچه درست پیش نرفته و آنچه دیگران باید درباره‌اش تصمیم بگیرند.",
};

const dicts: Record<Locale, Record<string, string>> = { en: {}, fa };

type Ctx = { locale: Locale; dir: "ltr" | "rtl"; setLocale: (l: Locale) => void; t: (s: string) => string; num: (n: number) => string };
const I18nCtx = createContext<Ctx>({ locale: "en", dir: "ltr", setLocale: () => {}, t: (s) => s, num: (n) => n.toLocaleString("en-US") });

function initial(): Locale {
  const saved = localStorage.getItem("aether.locale");
  if (saved === "en" || saved === "fa") return saved;
  return navigator.language?.toLowerCase().startsWith("fa") ? "fa" : "en";
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(initial);
  const dir = LOCALES.find((l) => l.id === locale)!.dir;
  useEffect(() => {
    document.documentElement.lang = locale;
    document.documentElement.dir = dir;
  }, [locale, dir]);
  const setLocale = useCallback((l: Locale) => { localStorage.setItem("aether.locale", l); setLocaleState(l); }, []);
  const value = useMemo<Ctx>(() => {
    const d = dicts[locale];
    const nf = new Intl.NumberFormat(locale === "fa" ? "fa-IR" : "en-US");
    return { locale, dir, setLocale, t: (s) => d[s] ?? s, num: (n) => nf.format(n) };
  }, [locale, dir, setLocale]);
  return <I18nCtx.Provider value={value}>{children}</I18nCtx.Provider>;
}

export const useI18n = () => useContext(I18nCtx);

// Translation coverage, for tests and the settings page.
export function coverage(locale: Locale): number {
  return Object.keys(dicts[locale]).length;
}

export function LanguageSwitch({ className }: { className?: string }) {
  const { locale, setLocale, t } = useI18n();
  return (
    <select aria-label={t("Language")} className={className ?? "input h-8 w-auto py-0 text-[12px]"} value={locale} onChange={(e) => setLocale(e.target.value as Locale)}>
      {LOCALES.map((l) => <option key={l.id} value={l.id} lang={l.id}>{l.label}</option>)}
    </select>
  );
}
