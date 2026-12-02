"""مولّد تلقائياً — مكتبة charset_normalizer لـ APL.

كشف ترميز النصوص.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية charset_normalizer، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

CHARSET_NORMALIZER_FUNCS = {
    "تشارست_نورمالايزر_ابي_فروم_بايتات": "charset_normalizer.api.from_bytes",
    "تشارست_نورمالايزر_ابي_فروم_فب": "charset_normalizer.api.from_fp",
    "تشارست_نورمالايزر_ابي_فروم_مسار": "charset_normalizer.api.from_path",
    "تشارست_نورمالايزر_ابي_يس_بيناري": "charset_normalizer.api.is_binary",
    "تشارست_نورمالايزر_كونستانت_كومباتيبل_فاميلي_مدى": "charset_normalizer.constant.CompatibleFamillyRange",
    "تشارست_نورمالايزر_ليجاسي_ديتيكت": "charset_normalizer.legacy.detect",
    "تشارست_نورمالايزر_مد_ارابيك_يسولاتيد_فورم_بلوجين": "charset_normalizer.md.ArabicIsolatedFormPlugin",
    "تشارست_نورمالايزر_مد_ارابيك_يسولاتيد_فورم_بلوجين_ريسيت": "charset_normalizer.md.ArabicIsolatedFormPlugin.reset",
    "تشارست_نورمالايزر_مد_ارابيك_يسولاتيد_فورم_بلوجين_فيد_معلومات": "charset_normalizer.md.ArabicIsolatedFormPlugin.feed_info",
    "تشارست_نورمالايزر_مد_ارتشيك_وبير_لوير_بلوجين": "charset_normalizer.md.ArchaicUpperLowerPlugin",
    "تشارست_نورمالايزر_مد_ارتشيك_وبير_لوير_بلوجين_ريسيت": "charset_normalizer.md.ArchaicUpperLowerPlugin.reset",
    "تشارست_نورمالايزر_مد_ارتشيك_وبير_لوير_بلوجين_فيد_معلومات": "charset_normalizer.md.ArchaicUpperLowerPlugin.feed_info",
    "تشارست_نورمالايزر_مد_تو_كثير_اكسينتواتيد_بلوجين": "charset_normalizer.md.TooManyAccentuatedPlugin",
    "تشارست_نورمالايزر_مد_تو_كثير_اكسينتواتيد_بلوجين_ريسيت": "charset_normalizer.md.TooManyAccentuatedPlugin.reset",
    "تشارست_نورمالايزر_مد_تو_كثير_اكسينتواتيد_بلوجين_فيد_معلومات": "charset_normalizer.md.TooManyAccentuatedPlugin.feed_info",
    "تشارست_نورمالايزر_مد_تو_كثير_سيمبول_ور_بونكتواتيون_بلوجين": "charset_normalizer.md.TooManySymbolOrPunctuationPlugin",
    "تشارست_نورمالايزر_مد_تو_كثير_سيمبول_ور_بونكتواتيون_بلوجين_ريسيت": "charset_normalizer.md.TooManySymbolOrPunctuationPlugin.reset",
    "تشارست_نورمالايزر_مد_تو_كثير_سيمبول_ور_بونكتواتيون_بلوجين_فيد_معلومات": "charset_normalizer.md.TooManySymbolOrPunctuationPlugin.feed_info",
    "تشارست_نورمالايزر_مد_حرف_معلومات": "charset_normalizer.md.CharInfo",
    "تشارست_نورمالايزر_مد_سوبير_ويرد_كلمة_بلوجين": "charset_normalizer.md.SuperWeirdWordPlugin",
    "تشارست_نورمالايزر_مد_سوبير_ويرد_كلمة_بلوجين_ريسيت": "charset_normalizer.md.SuperWeirdWordPlugin.reset",
    "تشارست_نورمالايزر_مد_سوبير_ويرد_كلمة_بلوجين_فيد_معلومات": "charset_normalizer.md.SuperWeirdWordPlugin.feed_info",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_دوبليكات_اكسينت_بلوجين": "charset_normalizer.md.SuspiciousDuplicateAccentPlugin",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_دوبليكات_اكسينت_بلوجين_ريسيت": "charset_normalizer.md.SuspiciousDuplicateAccentPlugin.reset",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_دوبليكات_اكسينت_بلوجين_فيد_معلومات": "charset_normalizer.md.SuspiciousDuplicateAccentPlugin.feed_info",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_كاتاكانا_بلوجين": "charset_normalizer.md.SuspiciousKatakanaPlugin",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_كاتاكانا_بلوجين_ريسيت": "charset_normalizer.md.SuspiciousKatakanaPlugin.reset",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_كاتاكانا_بلوجين_فيد_معلومات": "charset_normalizer.md.SuspiciousKatakanaPlugin.feed_info",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_مدى": "charset_normalizer.md.SuspiciousRange",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_مدى_ريسيت": "charset_normalizer.md.SuspiciousRange.reset",
    "تشارست_نورمالايزر_مد_سوسبيسياوس_مدى_فيد_معلومات": "charset_normalizer.md.SuspiciousRange.feed_info",
    "تشارست_نورمالايزر_مد_كجك_ونكومون_بلوجين": "charset_normalizer.md.CjkUncommonPlugin",
    "تشارست_نورمالايزر_مد_كجك_ونكومون_بلوجين_ريسيت": "charset_normalizer.md.CjkUncommonPlugin.reset",
    "تشارست_نورمالايزر_مد_كجك_ونكومون_بلوجين_فيد_معلومات": "charset_normalizer.md.CjkUncommonPlugin.feed_info",
    "تشارست_نورمالايزر_مد_ميس_ديتيكتور_بلوجين": "charset_normalizer.md.MessDetectorPlugin",
    "تشارست_نورمالايزر_مد_ميس_ديتيكتور_بلوجين_ريسيت": "charset_normalizer.md.MessDetectorPlugin.reset",
    "تشارست_نورمالايزر_مد_ميس_ديتيكتور_بلوجين_فيد_معلومات": "charset_normalizer.md.MessDetectorPlugin.feed_info",
    "تشارست_نورمالايزر_مد_ونبرينتابل_بلوجين": "charset_normalizer.md.UnprintablePlugin",
    "تشارست_نورمالايزر_مد_ونبرينتابل_بلوجين_ريسيت": "charset_normalizer.md.UnprintablePlugin.reset",
    "تشارست_نورمالايزر_مد_ونبرينتابل_بلوجين_فيد_معلومات": "charset_normalizer.md.UnprintablePlugin.feed_info",
    "تشارست_نورمالايزر_موديلس_تشارسيت_طابق": "charset_normalizer.models.CharsetMatch",
    "تشارست_نورمالايزر_موديلس_تشارسيت_طابق_أضف_سوبماتش": "charset_normalizer.models.CharsetMatch.add_submatch",
    "تشارست_نورمالايزر_موديلس_تشارسيت_طابق_اوتبوت": "charset_normalizer.models.CharsetMatch.output",
    "تشارست_نورمالايزر_موديلس_تشارسيت_مطابقات": "charset_normalizer.models.CharsetMatches",
    "تشارست_نورمالايزر_موديلس_تشارسيت_مطابقات_ألحق": "charset_normalizer.models.CharsetMatches.append",
    "تشارست_نورمالايزر_موديلس_تشارسيت_مطابقات_أول": "charset_normalizer.models.CharsetMatches.first",
    "تشارست_نورمالايزر_موديلس_تشارسيت_مطابقات_بيست": "charset_normalizer.models.CharsetMatches.best",
    "تشارست_نورمالايزر_موديلس_كلي_ديتيكتيون_نتيجة": "charset_normalizer.models.CliDetectionResult",
    "تشارست_نورمالايزر_موديلس_كلي_ديتيكتيون_نتيجة_إلى_جسون": "charset_normalizer.models.CliDetectionResult.to_json",
    "تشارست_نورمالايزر_وتيلس_أي_سبيسيفيد_ينكودينج": "charset_normalizer.utils.any_specified_encoding",
    "تشارست_نورمالايزر_وتيلس_احذف_اكسينت": "charset_normalizer.utils.remove_accent",
    "تشارست_نورمالايزر_وتيلس_شاولد_ستريب_سيج_ور_بوم": "charset_normalizer.utils.should_strip_sig_or_bom",
    "تشارست_نورمالايزر_وتيلس_ضبط_تسجيل_هاندلير": "charset_normalizer.utils.set_logging_handler",
    "تشارست_نورمالايزر_وتيلس_كب_سيميلاريتي": "charset_normalizer.utils.cp_similarity",
    "تشارست_نورمالايزر_وتيلس_كوت_تسلسل_تشونكس": "charset_normalizer.utils.cut_sequence_chunks",
    "تشارست_نورمالايزر_وتيلس_ونيكود_مدى": "charset_normalizer.utils.unicode_range",
    "تشارست_نورمالايزر_وتيلس_يانا_اسم": "charset_normalizer.utils.iana_name",
    "تشارست_نورمالايزر_وتيلس_يدينتيفي_سيج_ور_بوم": "charset_normalizer.utils.identify_sig_or_bom",
    "تشارست_نورمالايزر_وتيلس_يس_ارابيك": "charset_normalizer.utils.is_arabic",
    "تشارست_نورمالايزر_وتيلس_يس_ارابيك_يسولاتيد_فورم": "charset_normalizer.utils.is_arabic_isolated_form",
    "تشارست_نورمالايزر_وتيلس_يس_اكسينتواتيد": "charset_normalizer.utils.is_accentuated",
    "تشارست_نورمالايزر_وتيلس_يس_بونكتواتيون": "charset_normalizer.utils.is_punctuation",
    "تشارست_نورمالايزر_وتيلس_يس_ثي": "charset_normalizer.utils.is_thai",
    "تشارست_نورمالايزر_وتيلس_يس_سيباراتور": "charset_normalizer.utils.is_separator",
    "تشارست_نورمالايزر_وتيلس_يس_سيمبول": "charset_normalizer.utils.is_symbol",
    "تشارست_نورمالايزر_وتيلس_يس_كاتاكانا": "charset_normalizer.utils.is_katakana",
    "تشارست_نورمالايزر_وتيلس_يس_كاس_فاريابل": "charset_normalizer.utils.is_case_variable",
    "تشارست_نورمالايزر_وتيلس_يس_كب_سيميلار": "charset_normalizer.utils.is_cp_similar",
    "تشارست_نورمالايزر_وتيلس_يس_كجك": "charset_normalizer.utils.is_cjk",
    "تشارست_نورمالايزر_وتيلس_يس_كجك_ونكومون": "charset_normalizer.utils.is_cjk_uncommon",
    "تشارست_نورمالايزر_وتيلس_يس_لاتين": "charset_normalizer.utils.is_latin",
    "تشارست_نورمالايزر_وتيلس_يس_مولتي_بيت_ينكودينج": "charset_normalizer.utils.is_multi_byte_encoding",
    "تشارست_نورمالايزر_وتيلس_يس_هانجول": "charset_normalizer.utils.is_hangul",
    "تشارست_نورمالايزر_وتيلس_يس_هيراجانا": "charset_normalizer.utils.is_hiragana",
    "تشارست_نورمالايزر_وتيلس_يس_ونبرينتابل": "charset_normalizer.utils.is_unprintable",
    "تشارست_نورمالايزر_وتيلس_يس_ونيكود_مدى_سيكونداري": "charset_normalizer.utils.is_unicode_range_secondary",
    "تشارست_نورمالايزر_وتيلس_يس_يموتيكون": "charset_normalizer.utils.is_emoticon",
}

CHARSET_NORMALIZER_CONSTS = {
    "تشارست_نورمالايزر_ابي_TOO_BIG_تسلسل": "charset_normalizer.api.TOO_BIG_SEQUENCE",
    "تشارست_نورمالايزر_ابي_TOO_SMALL_تسلسل": "charset_normalizer.api.TOO_SMALL_SEQUENCE",
    "تشارست_نورمالايزر_ابي_TRACE": "charset_normalizer.api.TRACE",
    "تشارست_نورمالايزر_كد_TOO_SMALL_تسلسل": "charset_normalizer.cd.TOO_SMALL_SEQUENCE",
    "تشارست_نورمالايزر_كد_لانجواج_سوبورتيد_COUNT": "charset_normalizer.cd.LANGUAGE_SUPPORTED_COUNT",
    "تشارست_نورمالايزر_كونستانت_BOM_UTF16_BE": "charset_normalizer.constant.BOM_UTF16_BE",
    "تشارست_نورمالايزر_كونستانت_BOM_UTF16_LE": "charset_normalizer.constant.BOM_UTF16_LE",
    "تشارست_نورمالايزر_كونستانت_BOM_UTF32_BE": "charset_normalizer.constant.BOM_UTF32_BE",
    "تشارست_نورمالايزر_كونستانت_BOM_UTF32_LE": "charset_normalizer.constant.BOM_UTF32_LE",
    "تشارست_نورمالايزر_كونستانت_BOM_UTF8": "charset_normalizer.constant.BOM_UTF8",
    "تشارست_نورمالايزر_كونستانت_IANA_سوبورتيد_COUNT": "charset_normalizer.constant.IANA_SUPPORTED_COUNT",
    "تشارست_نورمالايزر_كونستانت_TOO_BIG_تسلسل": "charset_normalizer.constant.TOO_BIG_SEQUENCE",
    "تشارست_نورمالايزر_كونستانت_TOO_SMALL_تسلسل": "charset_normalizer.constant.TOO_SMALL_SEQUENCE",
    "تشارست_نورمالايزر_كونستانت_TRACE": "charset_normalizer.constant.TRACE",
    "تشارست_نورمالايزر_كونستانت_UTF8_ماكسيمال_الوكاتيون": "charset_normalizer.constant.UTF8_MAXIMAL_ALLOCATION",
    "تشارست_نورمالايزر_كونستانت_كومون_تشينيس_تشاراكتيرس": "charset_normalizer.constant.COMMON_CHINESE_CHARACTERS",
    "تشارست_نورمالايزر_كونستانت_كومون_جابانيس_تشاراكتيرس": "charset_normalizer.constant.COMMON_JAPANESE_CHARACTERS",
    "تشارست_نورمالايزر_كونستانت_كومون_كورين_تشاراكتيرس": "charset_normalizer.constant.COMMON_KOREAN_CHARACTERS",
    "تشارست_نورمالايزر_كونستانت_لانجواج_سوبورتيد_COUNT": "charset_normalizer.constant.LANGUAGE_SUPPORTED_COUNT",
    "تشارست_نورمالايزر_كونستانت_يجنوريكاس": "charset_normalizer.constant.IGNORECASE",
    "تشارست_نورمالايزر_ليجاسي_TOO_SMALL_تسلسل": "charset_normalizer.legacy.TOO_SMALL_SEQUENCE",
    "تشارست_نورمالايزر_ليجاسي_TYPE_تشيكينج": "charset_normalizer.legacy.TYPE_CHECKING",
    "تشارست_نورمالايزر_مد_TRACE": "charset_normalizer.md.TRACE",
    "تشارست_نورمالايزر_موديلس_TOO_BIG_تسلسل": "charset_normalizer.models.TOO_BIG_SEQUENCE",
}

IMPORT_MODULES = ['charset_normalizer', 'charset_normalizer.api', 'charset_normalizer.cd', 'charset_normalizer.constant', 'charset_normalizer.legacy', 'charset_normalizer.md', 'charset_normalizer.models', 'charset_normalizer.utils']
IMPORT_CHECK = r"(?<![\w.])(?:charset_normalizer)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

CHARSET_NORMALIZER_HELP = [
    "# charset_normalizer - كشف ترميز النصوص",
]

_CHARSET_NORMALIZER_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _charset_normalizer_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in CHARSET_NORMALIZER_CONSTS:
        return CHARSET_NORMALIZER_CONSTS[word]
    if word in CHARSET_NORMALIZER_FUNCS:
        return CHARSET_NORMALIZER_FUNCS[word] + (open_paren or "")
    return match.group(0)


def CHARSET_NORMALIZER_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _CHARSET_NORMALIZER_TOKEN.sub(_charset_normalizer_replace, text)
