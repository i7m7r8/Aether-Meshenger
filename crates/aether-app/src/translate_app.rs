//! On-device BN <-> EN dictionary helper (innovation).
//!
//! Signal/Telegram translation either does not exist or sends
//! the message to a cloud translator. Aether is serverless, so
//! this helper never leaves the device: a bundled word table
//! (306 curated common chat words), an expanded dictionary
//! (2,000 Bengali headwords with English glosses, plus 493
//! conservatively inverted English headwords, from English
//! Wiktionary via Wiktextract/kaikki.org, CC BY-SA 4.0 — see
//! `translate_dict_bn.rs` and `tools/build_translate_dict.py`),
//! a common-phrase table, and a romanised-Bangla ("Banglish")
//! table produce a word-by-word gloss from the message
//! long-press sheet. The curated chat table wins over the
//! expanded table in both directions.
//!
//! Honesty rules, enforced by construction and stated in the
//! sheet note:
//! - This is a dictionary gloss, **not** machine translation.
//!   Grammar, word order and context are not handled; the
//!   gloss keeps the original word order.
//! - Unknown words are shown as unknown, never guessed. The
//!   summary reports real coverage (`known/total` words).
//! - Stemmed matches (English `-ing`/`-s`, Bengali suffixes
//!   like `টা`/`কে`/`তে`) are marked approximate.
//! - Nothing is sent anywhere: no network, no server, the
//!   tables below are compiled into the app.

use std::sync::Arc;

use slint::{ModelRc, SharedString, VecModel, Weak};

use crate::{AppState, AppWindow, TranslateRowItem, copy_text_to_clipboard, is_bn};

// Generated expanded tables (2,000 Bengali headwords and the
// conservative English inversion), Wiktionary CC BY-SA 4.0.
// Regenerate with `tools/build_translate_dict.py`.
include!("translate_dict_bn.rs");

/// Which way the gloss runs, detected from the script (and,
/// for Latin text, from which table actually matches).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    EnToBn,
    BnToEn,
    /// Romanised Bengali ("kemon acho") glossed into English.
    RomanBnToEn,
    /// No letters to gloss (emoji / numbers / links only).
    Unknown,
}

/// One glossed word. `state` is `"known"`, `"approx"`,
/// `"unknown"` or `"phrase"` for the Slint row styling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GlossRow {
    pub word: String,
    pub meaning: String,
    pub state: &'static str,
}

/// Result of glossing one message body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Gloss {
    pub direction: Direction,
    pub rows: Vec<GlossRow>,
    /// Words with a dictionary meaning (exact or stemmed).
    pub known: usize,
    /// Words considered (letter-bearing tokens only).
    pub total: usize,
    /// Whole-message phrase-table match, when one exists.
    pub phrase: Option<String>,
}

/// Common chat vocabulary, English -> Bengali. Reverse lookup
/// scans the same table, so both directions stay in sync.
const WORDS: &[(&str, &str)] = &[
    ("i", "আমি"),
    ("me", "আমাকে"),
    ("my", "আমার"),
    ("you", "তুমি/আপনি"),
    ("your", "তোমার/আপনার"),
    ("he", "সে"),
    ("she", "সে"),
    ("we", "আমরা"),
    ("they", "তারা"),
    ("this", "এটা"),
    ("that", "ওটা"),
    ("here", "এখানে"),
    ("there", "ওখানে"),
    ("where", "কোথায়"),
    ("when", "কখন"),
    ("why", "কেন"),
    ("how", "কেমন/কীভাবে"),
    ("what", "কী"),
    ("who", "কে"),
    ("which", "কোনটা"),
    ("yes", "হ্যাঁ"),
    ("no", "না"),
    ("not", "না/নয়"),
    ("okay", "ঠিক আছে"),
    ("ok", "ঠিক আছে"),
    ("please", "দয়া করে"),
    ("thanks", "ধন্যবাদ"),
    ("thank", "ধন্যবাদ"),
    ("sorry", "দুঃখিত"),
    ("hello", "হ্যালো/সালাম"),
    ("hi", "হাই"),
    ("bye", "বিদায়"),
    ("good", "ভালো"),
    ("bad", "খারাপ"),
    ("great", "দারুণ"),
    ("nice", "সুন্দর/ভালো"),
    ("beautiful", "সুন্দর"),
    ("happy", "খুশি"),
    ("sad", "দুঃখী"),
    ("angry", "রাগী"),
    ("tired", "ক্লান্ত"),
    ("busy", "ব্যস্ত"),
    ("free", "ফ্রি/মুক্ত"),
    ("ready", "প্রস্তুত"),
    ("now", "এখন"),
    ("today", "আজ"),
    ("tomorrow", "আগামীকাল"),
    ("yesterday", "গতকাল"),
    ("morning", "সকাল"),
    ("evening", "সন্ধ্যা"),
    ("night", "রাত"),
    ("day", "দিন"),
    ("time", "সময়"),
    ("later", "পরে"),
    ("soon", "শীঘ্রই"),
    ("always", "সবসময়"),
    ("never", "কখনো না"),
    ("again", "আবার"),
    ("also", "ও/আরও"),
    ("very", "খুব"),
    ("much", "অনেক"),
    ("many", "অনেক"),
    ("little", "অল্প"),
    ("more", "আরও"),
    ("all", "সব"),
    ("some", "কিছু"),
    ("any", "কোনো"),
    ("every", "প্রতিটি"),
    ("other", "অন্য"),
    ("same", "একই"),
    ("new", "নতুন"),
    ("old", "পুরনো"),
    ("big", "বড়"),
    ("small", "ছোট"),
    ("long", "লম্বা"),
    ("short", "ছোট/খাটো"),
    ("fast", "দ্রুত"),
    ("slow", "ধীরে"),
    ("easy", "সহজ"),
    ("hard", "কঠিন"),
    ("important", "গুরুত্বপূর্ণ"),
    ("right", "ঠিক/ডান"),
    ("wrong", "ভুল"),
    ("true", "সত্য"),
    ("sure", "নিশ্চিত"),
    ("maybe", "হয়তো"),
    ("really", "সত্যিই"),
    ("just", "শুধু"),
    ("only", "শুধু"),
    ("still", "এখনো"),
    ("already", "ইতিমধ্যে"),
    ("yet", "এখনো"),
    ("but", "কিন্তু"),
    ("and", "এবং/আর"),
    ("or", "অথবা/বা"),
    ("if", "যদি"),
    ("because", "কারণ"),
    ("so", "তাই"),
    ("then", "তারপর"),
    ("before", "আগে"),
    ("after", "পরে"),
    ("with", "সঙ্গে"),
    ("without", "ছাড়া"),
    ("for", "জন্য"),
    ("from", "থেকে"),
    ("to", "তে/কাছে"),
    ("at", "তে"),
    ("in", "ভেতরে/তে"),
    ("on", "উপরে"),
    ("of", "এর"),
    ("about", "সম্পর্কে"),
    ("like", "মতো/পছন্দ"),
    ("love", "ভালোবাসা"),
    ("friend", "বন্ধু"),
    ("family", "পরিবার"),
    ("mother", "মা"),
    ("father", "বাবা"),
    ("brother", "ভাই"),
    ("sister", "বোন"),
    ("child", "শিশু"),
    ("man", "মানুষ/লোক"),
    ("woman", "মহিলা"),
    ("people", "মানুষজন"),
    ("name", "নাম"),
    ("home", "বাড়ি"),
    ("house", "বাড়ি"),
    ("room", "ঘর"),
    ("school", "স্কুল"),
    ("office", "অফিস"),
    ("work", "কাজ"),
    ("job", "চাকরি"),
    ("money", "টাকা"),
    ("price", "দাম"),
    ("shop", "দোকান"),
    ("market", "বাজার"),
    ("food", "খাবার"),
    ("water", "পানি"),
    ("tea", "চা"),
    ("rice", "ভাত/চাল"),
    ("phone", "ফোন"),
    ("message", "বার্তা"),
    ("call", "কল"),
    ("photo", "ছবি"),
    ("video", "ভিডিও"),
    ("voice", "কণ্ঠ"),
    ("internet", "ইন্টারনেট"),
    ("network", "নেটওয়ার্ক"),
    ("battery", "ব্যাটারি"),
    ("charge", "চার্জ"),
    ("problem", "সমস্যা"),
    ("question", "প্রশ্ন"),
    ("answer", "উত্তর"),
    ("help", "সাহায্য"),
    ("need", "দরকার"),
    ("want", "চাই"),
    ("can", "পারা"),
    ("will", "হবে"),
    ("should", "উচিত"),
    ("must", "অবশ্যই"),
    ("go", "যাওয়া"),
    ("come", "আসা"),
    ("see", "দেখা"),
    ("look", "তাকানো"),
    ("hear", "শোনা"),
    ("listen", "শোনা"),
    ("say", "বলা"),
    ("tell", "বলা"),
    ("talk", "কথা বলা"),
    ("speak", "বলা"),
    ("ask", "জিজ্ঞাসা করা"),
    ("know", "জানা"),
    ("think", "ভাবা"),
    ("understand", "বোঝা"),
    ("remember", "মনে রাখা"),
    ("forget", "ভুলে যাওয়া"),
    ("wait", "অপেক্ষা"),
    ("send", "পাঠানো"),
    ("receive", "পাওয়া"),
    ("give", "দেওয়া"),
    ("take", "নেওয়া"),
    ("buy", "কেনা"),
    ("sell", "বেচা"),
    ("pay", "পরিশোধ"),
    ("eat", "খাওয়া"),
    ("drink", "পান করা"),
    ("sleep", "ঘুমানো"),
    ("wake", "জাগা"),
    ("sit", "বসা"),
    ("stand", "দাঁড়ানো"),
    ("walk", "হাঁটা"),
    ("run", "দৌড়ানো"),
    ("read", "পড়া"),
    ("write", "লেখা"),
    ("learn", "শেখা"),
    ("teach", "শেখানো"),
    ("play", "খেলা"),
    ("watch", "দেখা"),
    ("open", "খোলা"),
    ("close", "বন্ধ করা"),
    ("start", "শুরু"),
    ("finish", "শেষ করা"),
    ("stop", "থামা"),
    ("try", "চেষ্টা"),
    ("use", "ব্যবহার"),
    ("make", "বানানো"),
    ("do", "করা"),
    ("get", "পাওয়া"),
    ("keep", "রাখা"),
    ("leave", "ছাড়া"),
    ("stay", "থাকা"),
    ("live", "বাস করা"),
    ("die", "মরা"),
    ("meet", "দেখা করা"),
    ("bring", "আনা"),
    ("show", "দেখানো"),
    ("find", "খুঁজে পাওয়া"),
    ("lose", "হারানো"),
    ("win", "জেতা"),
    ("rain", "বৃষ্টি"),
    ("weather", "আবহাওয়া"),
    ("hot", "গরম"),
    ("cold", "ঠান্ডা"),
    ("road", "রাস্তা"),
    ("village", "গ্রাম"),
    ("city", "শহর"),
    ("country", "দেশ"),
    ("world", "পৃথিবী"),
    ("life", "জীবন"),
    ("heart", "হৃদয়/মন"),
    ("hand", "হাত"),
    ("eye", "চোখ"),
    ("head", "মাথা"),
    ("book", "বই"),
    ("story", "গল্প"),
    ("song", "গান"),
    ("movie", "সিনেমা"),
    ("game", "খেলা"),
    ("news", "খবর"),
    ("safe", "নিরাপদ"),
    ("danger", "বিপদ"),
    ("sick", "অসুস্থ"),
    ("doctor", "ডাক্তার"),
    ("hospital", "হাসপাতাল"),
    ("medicine", "ওষুধ"),
    ("hungry", "ক্ষুধার্ত"),
    ("thirsty", "তৃষ্ণার্ত"),
    ("careful", "সাবধান"),
    ("quickly", "তাড়াতাড়ি"),
    ("slowly", "আস্তে"),
    ("together", "একসঙ্গে"),
    ("alone", "একা"),
    ("everyone", "সবাই"),
    ("someone", "কেউ"),
    ("nothing", "কিছুই না"),
    ("everything", "সবকিছু"),
    ("something", "কিছু"),
    ("welcome", "স্বাগতম"),
    ("congratulations", "অভিনন্দন"),
    ("birthday", "জন্মদিন"),
    ("prayer", "দোয়া/নামাজ"),
    ("god", "আল্লাহ/ঈশ্বর"),
    ("peace", "শান্তি"),
    ("truth", "সত্য"),
    ("lie", "মিথ্যা"),
    ("promise", "প্রতিশ্রুতি"),
    ("hope", "আশা"),
    ("dream", "স্বপ্ন"),
    ("feel", "অনুভব করা"),
    ("miss", "মিস করা"),
    ("wish", "ইচ্ছা"),
    ("late", "দেরি"),
    ("early", "তাড়াতাড়ি/আগে"),
    ("far", "দূরে"),
    ("near", "কাছে"),
    ("inside", "ভেতরে"),
    ("outside", "বাইরে"),
    ("up", "উপরে"),
    ("down", "নিচে"),
    ("left", "বাম"),
    ("back", "পেছনে/ফিরে"),
    ("first", "প্রথম"),
    ("last", "শেষ"),
    ("next", "পরের"),
    ("one", "এক"),
    ("two", "দুই"),
    ("three", "তিন"),
    ("four", "চার"),
    ("five", "পাঁচ"),
    ("ten", "দশ"),
    ("hundred", "শত"),
    ("thousand", "হাজার"),
    ("is", "হয়/আছে"),
    ("are", "আছে/হয়"),
    ("am", "হই/আছি"),
    ("was", "ছিল"),
    ("were", "ছিল"),
    ("have", "আছে"),
    ("has", "আছে"),
    ("had", "ছিল"),
    ("be", "হওয়া"),
    ("been", "হয়েছে"),
    ("did", "করেছিল"),
    ("done", "হয়ে গেছে"),
    ("going", "যাচ্ছে"),
    ("coming", "আসছে"),
    ("waited", "অপেক্ষা করেছিল"),
];

/// Whole-message common phrases, English <-> Bengali. Matched
/// on the normalised full text, so a hit is a real phrase
/// equivalent, not a word-by-word guess.
const PHRASES: &[(&str, &str)] = &[
    ("how are you", "কেমন আছো/আছেন"),
    ("i am fine", "আমি ভালো আছি"),
    ("i am good", "আমি ভালো আছি"),
    ("thank you", "ধন্যবাদ"),
    ("thank you very much", "অনেক ধন্যবাদ"),
    ("good morning", "শুভ সকাল"),
    ("good night", "শুভ রাত্রি"),
    ("good evening", "শুভ সন্ধ্যা"),
    ("see you later", "পরে দেখা হবে"),
    ("see you tomorrow", "আগামীকাল দেখা হবে"),
    ("i love you", "আমি তোমাকে ভালোবাসি"),
    ("i miss you", "তোমাকে মিস করছি"),
    ("where are you", "তুমি কোথায়"),
    ("what are you doing", "কী করছো"),
    ("i am coming", "আমি আসছি"),
    ("i am going home", "আমি বাড়ি যাচ্ছি"),
    ("wait a minute", "এক মিনিট অপেক্ষা করো"),
    ("please wait", "দয়া করে অপেক্ষা করুন"),
    ("i understand", "আমি বুঝেছি"),
    ("i do not understand", "আমি বুঝিনি"),
    ("i don't understand", "আমি বুঝিনি"),
    ("no problem", "কোনো সমস্যা নেই"),
    ("take care", "যত্ন নিও"),
    ("happy birthday", "শুভ জন্মদিন"),
    ("congratulations", "অভিনন্দন"),
    ("welcome back", "ফিরে আসায় স্বাগতম"),
    ("call me", "আমাকে কল করো"),
    ("send me the photo", "ছবিটা আমাকে পাঠাও"),
    ("i am busy now", "আমি এখন ব্যস্ত"),
    ("talk later", "পরে কথা হবে"),
    ("are you okay", "তুমি ঠিক আছো তো"),
    ("i am okay", "আমি ঠিক আছি"),
    ("god bless you", "আল্লাহ তোমাকে ভালো রাখুন"),
    ("peace be upon you", "আসসালামু আলাইকুম"),
    ("what is your name", "তোমার নাম কী"),
    ("my name is", "আমার নাম"),
    ("nice to meet you", "তোমার সঙ্গে দেখা হয়ে ভালো লাগলো"),
    ("i am hungry", "আমার ক্ষুধা পেয়েছে"),
    ("lets go", "চলো যাই"),
    ("let's go", "চলো যাই"),
    ("come here", "এখানে এসো"),
    ("go home", "বাড়ি যাও"),
    ("be careful", "সাবধান থেকো"),
    ("do not worry", "চিন্তা করো না"),
    ("don't worry", "চিন্তা করো না"),
    ("i will come tomorrow", "আমি আগামীকাল আসবো"),
    ("did you eat", "খেয়েছো"),
    ("have you eaten", "খেয়েছো"),
    ("i have eaten", "আমি খেয়েছি"),
];

/// Romanised Bengali ("Banglish") words -> English meaning.
/// Spelling varies a lot in the wild; common variants are
/// listed, and misses stay honestly unknown.
const ROMAN_WORDS: &[(&str, &str)] = &[
    ("ami", "I"),
    ("tumi", "you"),
    ("apni", "you (polite)"),
    ("se", "he/she"),
    ("amra", "we"),
    ("tara", "they"),
    ("amar", "my"),
    ("tomar", "your"),
    ("apnar", "your (polite)"),
    ("kemon", "how"),
    ("acho", "are (you)"),
    ("achen", "are (you, polite)"),
    ("achi", "am"),
    ("ache", "is/has"),
    ("valo", "good"),
    ("bhalo", "good"),
    ("kharap", "bad"),
    ("dhonnobad", "thanks"),
    ("kothay", "where"),
    ("kokhon", "when"),
    ("keno", "why"),
    ("ki", "what"),
    ("ke", "who"),
    ("kivabe", "how"),
    ("ekhon", "now"),
    ("aj", "today"),
    ("ajke", "today"),
    ("kal", "tomorrow/yesterday"),
    ("agami", "next"),
    ("sokal", "morning"),
    ("rat", "night"),
    ("raat", "night"),
    ("din", "day"),
    ("somoy", "time"),
    ("pore", "later"),
    ("taratari", "quickly"),
    ("aste", "slowly"),
    ("bari", "home"),
    ("basha", "home"),
    ("ghor", "room"),
    ("kaj", "work"),
    ("taka", "money"),
    ("khabar", "food"),
    ("pani", "water"),
    ("cha", "tea"),
    ("bhat", "rice"),
    ("phone", "phone"),
    ("kotha", "talk/word"),
    ("bondhu", "friend"),
    ("ma", "mother"),
    ("baba", "father"),
    ("bhai", "brother"),
    ("bon", "sister"),
    ("nam", "name"),
    ("na", "no/not"),
    ("ha", "yes"),
    ("hya", "yes"),
    ("thik", "okay/right"),
    ("bhul", "wrong"),
    ("sotti", "true"),
    ("hoyto", "maybe"),
    ("khub", "very"),
    ("onek", "many/much"),
    ("olpo", "little"),
    ("sob", "all"),
    ("shob", "all"),
    ("kichu", "something"),
    ("keu", "someone"),
    ("jabo", "will go"),
    ("asbo", "will come"),
    ("ashbo", "will come"),
    ("jacchi", "going"),
    ("aschi", "coming"),
    ("ashchi", "coming"),
    ("dekha", "meeting/seeing"),
    ("hobe", "will be"),
    ("korbo", "will do"),
    ("korchi", "doing"),
    ("koro", "do"),
    ("korun", "do (polite)"),
    ("bolo", "say"),
    ("bolun", "say (polite)"),
    ("shuno", "listen"),
    ("dekho", "look"),
    ("jano", "know"),
    ("jani", "I know"),
    ("bujhlam", "understood"),
    ("bujhi", "understand"),
    ("mone", "in mind"),
    ("bhule", "forgetting"),
    ("opekkha", "waiting"),
    ("pathao", "send"),
    ("pathan", "send (polite)"),
    ("dao", "give"),
    ("nao", "take"),
    ("khao", "eat"),
    ("kheyecho", "have eaten"),
    ("kheyechi", "have eaten"),
    ("ghum", "sleep"),
    ("klanto", "tired"),
    ("besto", "busy"),
    ("byasto", "busy"),
    ("osustho", "sick"),
    ("sustho", "healthy"),
    ("sabdhane", "carefully"),
    ("chinta", "worry"),
    ("bhalobasha", "love"),
    ("bhalobashi", "I love"),
    ("miss", "miss"),
    ("kori", "I do"),
    ("kore", "does/doing"),
    ("cholo", "let's go"),
    ("eso", "come"),
    ("asho", "come"),
    ("jao", "go"),
    ("thako", "stay"),
    ("thakbo", "will stay"),
    ("lagbe", "will need"),
    ("dorkar", "need"),
    ("chai", "want"),
    ("parbo", "will be able"),
    ("pari", "can"),
    ("holo", "done/became"),
    ("hoye", "become"),
    ("geche", "has gone"),
    ("esecho", "have come"),
    ("eshecho", "have come"),
    ("brishti", "rain"),
    ("gorom", "hot"),
    ("thanda", "cold"),
    ("rasta", "road"),
    ("gram", "village"),
    ("shohor", "city"),
    ("desh", "country"),
    ("allah", "God"),
    ("doa", "prayer"),
    ("shanti", "peace"),
    ("asha", "hope"),
    ("shwapno", "dream"),
    ("swapno", "dream"),
    ("jibon", "life"),
    ("shubho", "good/happy"),
    ("jonmodin", "birthday"),
    ("salam", "greeting"),
    ("assalamualaikum", "peace be upon you"),
    ("inshallah", "God willing"),
    ("alhamdulillah", "praise be to God"),
    ("mashallah", "God has willed it"),
    ("ektu", "a little"),
    ("ektai", "only one"),
    ("abar", "again"),
    ("aro", "more"),
    ("ar", "and/more"),
    ("kintu", "but"),
    ("jodi", "if"),
    ("karon", "because"),
    ("tai", "so/therefore"),
    ("tarpor", "then"),
    ("age", "before"),
    ("sathe", "with"),
    ("shathe", "with"),
    ("chara", "without"),
    ("jonno", "for"),
    ("theke", "from"),
    ("kache", "near"),
    ("dure", "far"),
    ("bhitore", "inside"),
    ("baire", "outside"),
    ("upore", "above"),
    ("niche", "below"),
    ("prothom", "first"),
    ("shesh", "last/end"),
    ("notun", "new"),
    ("purono", "old"),
    ("boro", "big"),
    ("choto", "small"),
    ("sundor", "beautiful"),
    ("shundor", "beautiful"),
    ("moja", "fun"),
    ("bhoy", "fear"),
    ("rag", "anger"),
    ("kanna", "crying"),
    ("hashi", "smile"),
    ("problem", "problem"),
    ("shomossha", "problem"),
    ("sahajjo", "help"),
    ("help", "help"),
    ("call", "call"),
    ("chobi", "photo"),
    ("video", "video"),
    ("battery", "battery"),
    ("charge", "charge"),
    ("network", "network"),
    ("internet", "internet"),
    ("bazar", "market"),
    ("dokan", "shop"),
    ("dam", "price"),
    ("kinbo", "will buy"),
    ("school", "school"),
    ("office", "office"),
    ("porashona", "studies"),
    ("boi", "book"),
    ("golpo", "story"),
    ("gan", "song"),
    ("cinema", "movie"),
];

/// Romanised-Bangla whole phrases -> English.
const ROMAN_PHRASES: &[(&str, &str)] = &[
    ("kemon acho", "How are you?"),
    ("kemon achen", "How are you? (polite)"),
    ("ami valo achi", "I am fine"),
    ("ami bhalo achi", "I am fine"),
    ("dhonnobad", "Thank you"),
    ("onek dhonnobad", "Thank you very much"),
    ("shubho sokal", "Good morning"),
    ("shubho ratri", "Good night"),
    ("pore dekha hobe", "See you later"),
    ("kal dekha hobe", "See you tomorrow"),
    ("ami tomake bhalobashi", "I love you"),
    ("tomake miss kori", "I miss you"),
    ("tumi kothay", "Where are you?"),
    ("ki korcho", "What are you doing?"),
    ("ki koro", "What are you doing?"),
    ("ami aschi", "I am coming"),
    ("ami ashchi", "I am coming"),
    ("bari jacchi", "I am going home"),
    ("ektu opekkha koro", "Wait a little"),
    ("ami bujhlam", "I understand"),
    ("ami bujhi nai", "I did not understand"),
    ("kono problem nai", "No problem"),
    ("sabdhane thako", "Take care / stay careful"),
    ("shubho jonmodin", "Happy birthday"),
    ("amake call koro", "Call me"),
    ("chobita pathao", "Send the photo"),
    ("ami ekhon besto", "I am busy now"),
    ("pore kotha hobe", "Talk later"),
    ("tumi thik acho", "Are you okay?"),
    ("ami thik achi", "I am okay"),
    ("tomar nam ki", "What is your name?"),
    ("amar nam", "My name is"),
    ("kheyecho", "Have you eaten?"),
    ("ami kheyechi", "I have eaten"),
    ("cholo jai", "Let's go"),
    ("ekhane eso", "Come here"),
    ("bari jao", "Go home"),
    ("chinta koro na", "Do not worry"),
    ("ami kal asbo", "I will come tomorrow"),
    ("ami kal ashbo", "I will come tomorrow"),
    ("allah bhalo rakhuk", "May God keep you well"),
    ("assalamualaikum", "Peace be upon you"),
    ("kemon achis", "How are you? (informal)"),
    ("valo achi", "I am fine"),
    ("bhalo achi", "I am fine"),
];

fn is_bengali(ch: char) -> bool {
    ('\u{0980}'..='\u{09ff}').contains(&ch)
}

/// Letter-bearing tokens, punctuation trimmed. Numbers, emoji
/// and links carry no dictionary meaning and are skipped, so
/// coverage is about words only.
fn tokens(text: &str) -> Vec<String> {
    text.split_whitespace()
        .map(|raw| raw.trim_matches(|ch: char| !ch.is_alphabetic()).to_string())
        .filter(|token| token.chars().any(char::is_alphabetic))
        .filter(|token| !token.contains("://"))
        .collect()
}

fn normalised(text: &str) -> String {
    tokens(text)
        .iter()
        .map(|token| token.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn lookup_en(word: &str) -> Option<&'static str> {
    // Curated chat table first, then the expanded Wiktionary
    // inversion (sorted, so binary search).
    WORDS
        .iter()
        .find(|(en, _)| *en == word)
        .map(|(_, bn)| *bn)
        .or_else(|| {
            EN_WORDS_EXTRA
                .binary_search_by(|(en, _)| (*en).cmp(word))
                .ok()
                .map(|index| EN_WORDS_EXTRA[index].1)
        })
}

fn lookup_bn(word: &str) -> Option<&'static str> {
    // A Bengali gloss may list variants ("তুমি/আপনি"); match
    // any single variant back to the English headword. The
    // curated chat meaning wins; the expanded 2,000-headword
    // Wiktionary table (sorted, binary search) is the fallback.
    WORDS
        .iter()
        .find(|(_, bn)| bn.split('/').any(|variant| variant == word))
        .map(|(en, _)| *en)
        .or_else(|| {
            BN_WORDS
                .binary_search_by(|(bn, _)| (*bn).cmp(word))
                .ok()
                .map(|index| BN_WORDS[index].1)
        })
}

fn lookup_roman(word: &str) -> Option<&'static str> {
    ROMAN_WORDS
        .iter()
        .find(|(roman, _)| *roman == word)
        .map(|(_, en)| *en)
}

/// English stem-lite: plural / -ing / -ed / possessive retry.
/// Returns the meaning only when a real headword matches.
fn stem_en(word: &str) -> Option<&'static str> {
    let mut candidates: Vec<String> = Vec::new();
    for suffix in ["'s", "ing", "ed", "es", "s"] {
        if let Some(base) = word.strip_suffix(suffix) {
            if base.chars().count() >= 2 {
                candidates.push(base.to_string());
                candidates.push(format!("{base}e"));
            }
        }
    }
    if let Some(base) = word.strip_suffix("ies") {
        candidates.push(format!("{base}y"));
    }
    candidates.iter().find_map(|base| lookup_en(base))
}

/// Bengali suffix-lite: case/plural/classifier endings retry,
/// longest first so `গুলোকে` wins over `কে`.
fn stem_bn(word: &str) -> Option<&'static str> {
    const SUFFIXES: &[&str] = &[
        "গুলোকে",
        "গুলোর",
        "গুলো",
        "দেরকে",
        "দের",
        "টাকে",
        "টার",
        "টিকে",
        "টির",
        "খানা",
        "খানি",
        "টা",
        "টি",
        "কে",
        "এর",
        "তে",
        "য়ে",
        "য়",
        "র",
        "এ",
        "ও",
    ];
    for suffix in SUFFIXES {
        if let Some(base) = word.strip_suffix(suffix) {
            if base.chars().count() >= 2 {
                if let Some(meaning) = lookup_bn(base) {
                    return Some(meaning);
                }
            }
        }
    }
    None
}

/// Gloss one message body. Pure: same input, same output, no
/// I/O — unit-tested below and safe to call on the UI thread.
pub(crate) fn gloss(text: &str) -> Gloss {
    let words = tokens(text);
    if words.is_empty() {
        return Gloss {
            direction: Direction::Unknown,
            rows: Vec::new(),
            known: 0,
            total: 0,
            phrase: None,
        };
    }
    let bengali = text.chars().filter(|ch| is_bengali(*ch)).count();
    let latin = text.chars().filter(char::is_ascii_alphabetic).count();
    let direction = if bengali > 0 && bengali >= latin {
        Direction::BnToEn
    } else {
        // Latin script: whichever table actually matches more
        // words decides English vs romanised Bengali.
        let en_hits = words
            .iter()
            .filter(|word| lookup_en(&word.to_lowercase()).is_some())
            .count();
        let roman_hits = words
            .iter()
            .filter(|word| lookup_roman(&word.to_lowercase()).is_some())
            .count();
        if roman_hits > en_hits {
            Direction::RomanBnToEn
        } else {
            Direction::EnToBn
        }
    };

    let whole = normalised(text);
    let phrase = match direction {
        Direction::EnToBn => PHRASES
            .iter()
            .find(|(en, _)| *en == whole)
            .map(|(_, bn)| (*bn).to_string()),
        Direction::BnToEn => PHRASES
            .iter()
            .find(|(_, bn)| bn.split('/').any(|variant| variant == whole))
            .map(|(en, _)| (*en).to_string()),
        Direction::RomanBnToEn => ROMAN_PHRASES
            .iter()
            .find(|(roman, _)| *roman == whole)
            .map(|(_, en)| (*en).to_string()),
        Direction::Unknown => None,
    };

    let mut rows: Vec<GlossRow> = Vec::new();
    if let Some(phrase_text) = &phrase {
        rows.push(GlossRow {
            word: text.trim().to_string(),
            meaning: phrase_text.clone(),
            state: "phrase",
        });
    }
    let mut known = 0usize;
    for word in &words {
        let lower = word.to_lowercase();
        let (meaning, state) = match direction {
            Direction::EnToBn => match lookup_en(&lower) {
                Some(meaning) => (meaning.to_string(), "known"),
                None => match stem_en(&lower) {
                    Some(meaning) => (meaning.to_string(), "approx"),
                    None => (String::new(), "unknown"),
                },
            },
            Direction::BnToEn => match lookup_bn(word) {
                Some(meaning) => (meaning.to_string(), "known"),
                None => match stem_bn(word) {
                    Some(meaning) => (meaning.to_string(), "approx"),
                    None => (String::new(), "unknown"),
                },
            },
            Direction::RomanBnToEn => match lookup_roman(&lower) {
                Some(meaning) => (meaning.to_string(), "known"),
                None => (String::new(), "unknown"),
            },
            Direction::Unknown => (String::new(), "unknown"),
        };
        if state != "unknown" {
            known += 1;
        }
        rows.push(GlossRow {
            word: word.clone(),
            meaning,
            state,
        });
    }
    Gloss {
        direction,
        rows,
        known,
        total: words.len(),
        phrase,
    }
}

/// One-line honest summary: direction + real coverage.
pub(crate) fn summary(result: &Gloss, bn: bool) -> String {
    let direction = match (result.direction, bn) {
        (Direction::EnToBn, true) => "ইংরেজি → বাংলা",
        (Direction::EnToBn, false) => "English → Bengali",
        (Direction::BnToEn, true) => "বাংলা → ইংরেজি",
        (Direction::BnToEn, false) => "Bengali → English",
        (Direction::RomanBnToEn, true) => "রোমান বাংলা → ইংরেজি",
        (Direction::RomanBnToEn, false) => "Roman Bengali → English",
        (Direction::Unknown, true) => "শব্দ নেই",
        (Direction::Unknown, false) => "No words",
    };
    if result.total == 0 {
        return if bn {
            "এই বার্তায় অভিধানে দেখার মতো শব্দ নেই।".to_string()
        } else {
            "This message has no words to look up.".to_string()
        };
    }
    let phrase = if result.phrase.is_some() {
        if bn {
            " · পুরো বাক্যাংশ মিলেছে"
        } else {
            " · whole phrase matched"
        }
    } else {
        ""
    };
    if bn {
        format!(
            "{direction} · {}/{} শব্দ অভিধানে পাওয়া গেছে{phrase}",
            result.known, result.total
        )
    } else {
        format!(
            "{direction} · {}/{} words found in the dictionary{phrase}",
            result.known, result.total
        )
    }
}

/// Plain-text gloss for the clipboard.
pub(crate) fn copy_text(original: &str, result: &Gloss, bn: bool) -> String {
    let mut out = format!("{}\n{}\n", original.trim(), summary(result, bn));
    for row in &result.rows {
        if row.state == "unknown" {
            out.push_str(&format!("{} → ?\n", row.word));
        } else {
            out.push_str(&format!("{} → {}\n", row.word, row.meaning));
        }
    }
    out.trim_end().to_string()
}

fn show(app: &AppWindow, state: &AppState, message_id: &str) {
    let Ok(Some(record)) = state.store.get_message(message_id) else {
        return;
    };
    let bn = is_bn(state);
    let result = gloss(&record.body);
    let items: Vec<TranslateRowItem> = result
        .rows
        .iter()
        .map(|row| TranslateRowItem {
            word: SharedString::from(row.word.clone()),
            meaning: SharedString::from(if row.state == "unknown" {
                if bn {
                    "অভিধানে নেই".to_string()
                } else {
                    "not in dictionary".to_string()
                }
            } else {
                row.meaning.clone()
            }),
            state: SharedString::from(row.state),
        })
        .collect();
    app.set_translate_rows(ModelRc::new(VecModel::from(items)));
    app.set_translate_original(SharedString::from(record.body.trim()));
    app.set_translate_summary(SharedString::from(summary(&result, bn)));
    app.set_translate_for(SharedString::from(message_id));
    app.set_translate_visible(true);
}

/// Wire the dictionary-helper sheet callbacks.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_translate_helper(move |id| {
        if let Some(app) = weak.upgrade() {
            show(&app, &state_clone, id.as_str());
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_copy_translation(move |id| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(Some(record)) = state_clone.store.get_message(id.as_str()) else {
            return;
        };
        let bn = is_bn(&state_clone);
        let text = copy_text(&record.body, &gloss(&record.body), bn);
        let message = if copy_text_to_clipboard(&text) {
            if bn {
                "শব্দার্থ ক্লিপবোর্ডে কপি হয়েছে।"
            } else {
                "Gloss copied to clipboard."
            }
        } else if bn {
            "কপি করা যায়নি।"
        } else {
            "Could not copy."
        };
        app.set_status_text(SharedString::from(message));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_phrase_and_words_gloss_to_bengali() {
        let result = gloss("How are you?");
        assert_eq!(result.direction, Direction::EnToBn);
        assert_eq!(result.phrase.as_deref(), Some("কেমন আছো/আছেন"));
        assert_eq!(result.known, 3);
        assert_eq!(result.total, 3);
    }

    #[test]
    fn bengali_glosses_back_with_suffix_stemming() {
        let result = gloss("আমি বাড়িতে যাচ্ছি");
        assert_eq!(result.direction, Direction::BnToEn);
        // আমি exact, বাড়িতে stemmed to বাড়ি, যাচ্ছি unknown:
        // coverage must say so, never invent a meaning.
        assert_eq!(result.known, 2);
        assert_eq!(result.total, 3);
        assert_eq!(result.rows[1].state, "approx");
        assert_eq!(result.rows[2].state, "unknown");
        assert!(result.rows[2].meaning.is_empty());
    }

    #[test]
    fn roman_bangla_detected_by_table_hits() {
        let result = gloss("kemon acho, ami valo achi");
        assert_eq!(result.direction, Direction::RomanBnToEn);
        assert_eq!(result.known, result.total);
        let phrase = gloss("pore kotha hobe");
        assert_eq!(phrase.phrase.as_deref(), Some("Talk later"));
    }

    #[test]
    fn english_stemming_is_marked_approximate() {
        let result = gloss("sending photos");
        assert_eq!(result.rows[0].state, "approx");
        assert_eq!(result.rows[0].meaning, "পাঠানো");
        assert_eq!(result.rows[1].state, "approx");
    }

    #[test]
    fn unknown_and_wordless_messages_stay_honest() {
        let result = gloss("flibberty gibbet");
        assert_eq!(result.known, 0);
        assert!(summary(&result, false).contains("0/2"));
        let empty = gloss("😀 123 https://example.com");
        assert_eq!(empty.direction, Direction::Unknown);
        assert_eq!(empty.total, 0);
        assert!(summary(&empty, true).contains("শব্দ নেই"));
    }

    #[test]
    fn tables_have_no_duplicate_headwords() {
        for (index, (en, _)) in WORDS.iter().enumerate() {
            assert!(
                WORDS[..index].iter().all(|(other, _)| other != en),
                "duplicate English headword: {en}"
            );
        }
        for (index, (roman, _)) in ROMAN_WORDS.iter().enumerate() {
            assert!(
                ROMAN_WORDS[..index].iter().all(|(other, _)| other != roman),
                "duplicate roman headword: {roman}"
            );
        }
    }

    #[test]
    fn expanded_wiktionary_tables_are_2000_sorted_and_unique() {
        // Generated by tools/build_translate_dict.py from
        // Wiktionary (CC BY-SA 4.0); binary search in the
        // lookups relies on both tables staying sorted.
        assert_eq!(BN_WORDS.len(), 2000);
        assert!(BN_WORDS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(EN_WORDS_EXTRA.windows(2).all(|pair| pair[0].0 < pair[1].0));
        // The English inversion never repeats a curated
        // headword, so the chat meaning cannot be shadowed.
        assert!(
            EN_WORDS_EXTRA
                .iter()
                .all(|(en, _)| WORDS.iter().all(|(curated, _)| curated != en))
        );
    }

    #[test]
    fn expanded_dictionary_glosses_both_directions() {
        // Bengali words outside the curated chat table.
        let result = gloss("সমালোচনা হাতিয়ার");
        assert_eq!(result.direction, Direction::BnToEn);
        assert_eq!(result.known, 2);
        assert_eq!(result.rows[0].meaning, "review, criticism, censure");
        assert_eq!(result.rows[1].meaning, "weapon");
        // Chat sense wins over a rare noun sense in the source.
        assert_eq!(lookup_bn("কি"), Some("what"));
        assert_eq!(lookup_bn("বড়"), Some("big"));
        // English words only in the conservative inversion.
        let result = gloss("weapon priority");
        assert_eq!(result.direction, Direction::EnToBn);
        assert_eq!(result.known, 2);
        assert_eq!(result.rows[0].meaning, "হাতিয়ার");
        assert_eq!(result.rows[1].meaning, "অগ্রাধিকার");
        // Polysemy trap avoided: তারা is "they" (curated),
        // never inverted back from its "star" sense.
        assert_eq!(lookup_bn("তারা"), Some("they"));
        assert_eq!(lookup_en("star"), Some("তারকা"));
    }
}
