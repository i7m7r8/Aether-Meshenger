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

use std::fmt::Write as _;
use std::sync::Arc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use crate::{
    AppState, AppWindow, TranslateChipItem, TranslateRowItem, copy_text_to_clipboard, is_bn,
};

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
    /// First phrase-table match (whole message or embedded),
    /// when one exists.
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

/// Common phrases, English <-> Bengali. Matched as a token
/// sequence anywhere in the message (greedy longest match),
/// so a hit is a real phrase equivalent, not a word-by-word
/// guess. Bengali pronoun variants are `/`-separated full
/// forms (`তুমি কোথায়/আপনি কোথায়`).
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
    ("where are you", "তুমি কোথায়/আপনি কোথায়"),
    ("what are you doing", "কী করছো/আপনি কী করছেন"),
    ("i am coming", "আমি আসছি"),
    ("i am going home", "আমি বাড়ি যাচ্ছি"),
    ("wait a minute", "এক মিনিট অপেক্ষা করো"),
    ("please wait", "দয়া করে অপেক্ষা করুন"),
    ("i understand", "আমি বুঝেছি"),
    ("i do not understand", "আমি বুঝিনি"),
    ("i don't understand", "আমি বুঝিনি"),
    ("no problem", "কোনো সমস্যা নেই"),
    ("take care", "যত্ন নিও/যত্ন নেবেন"),
    ("happy birthday", "শুভ জন্মদিন"),
    ("congratulations", "অভিনন্দন"),
    ("welcome back", "ফিরে আসায় স্বাগতম"),
    ("call me", "আমাকে কল করো/আমাকে কল করুন"),
    ("send me the photo", "ছবিটা আমাকে পাঠাও/ছবিটা আমাকে পাঠান"),
    ("i am busy now", "আমি এখন ব্যস্ত"),
    ("talk later", "পরে কথা হবে"),
    ("are you okay", "তুমি ঠিক আছো তো/আপনি ঠিক আছেন তো"),
    ("i am okay", "আমি ঠিক আছি"),
    ("god bless you", "আল্লাহ তোমাকে ভালো রাখুন"),
    ("peace be upon you", "আসসালামু আলাইকুম"),
    ("what is your name", "তোমার নাম কী/আপনার নাম কী"),
    ("my name is", "আমার নাম"),
    (
        "nice to meet you",
        "তোমার সঙ্গে দেখা হয়ে ভালো লাগলো/আপনার সঙ্গে দেখা হয়ে ভালো লাগলো",
    ),
    ("i am hungry", "আমার ক্ষুধা পেয়েছে"),
    ("lets go", "চলো যাই"),
    ("let's go", "চলো যাই"),
    ("come here", "এখানে এসো/এখানে আসুন"),
    ("go home", "বাড়ি যাও/বাড়ি যান"),
    ("be careful", "সাবধান থেকো/সাবধান থাকুন"),
    ("do not worry", "চিন্তা করো না"),
    ("don't worry", "চিন্তা করো না"),
    ("i will come tomorrow", "আমি আগামীকাল আসবো"),
    ("did you eat", "খেয়েছো"),
    ("have you eaten", "খেয়েছো"),
    ("i have eaten", "আমি খেয়েছি"),
    ("good afternoon", "শুভ অপরাহ্ন"),
    ("good luck", "শুভকামনা রইলো"),
    ("best wishes", "শুভকামনা"),
    ("get well soon", "তাড়াতাড়ি সুস্থ হয়ে ওঠো/উঠুন"),
    ("sorry about that", "এজন্য দুঃখিত"),
    ("i am sorry", "আমি দুঃখিত"),
    ("excuse me", "মাফ করবেন"),
    ("of course", "অবশ্যই"),
    ("no thanks", "না, ধন্যবাদ"),
    ("yes please", "হ্যাঁ, দয়া করে"),
    ("you are welcome", "স্বাগতম"),
    ("long time no see", "অনেক দিন দেখা নেই"),
    (
        "how is your family",
        "তোমার পরিবার কেমন আছে/আপনার পরিবার কেমন আছে",
    ),
    ("how was your day", "তোমার দিন কেমন গেলো/আপনার দিন কেমন গেলো"),
    ("what is new", "নতুন কী খবর"),
    ("same to you", "তোমাকেও/আপনাকেও"),
    ("eid mubarak", "ঈদ মোবারক"),
    ("happy new year", "শুভ নববর্ষ"),
    ("happy anniversary", "শুভ বিবাহবার্ষিকী"),
    ("many happy returns", "বারবার ফিরে আসুক এই দিন"),
    ("are you online", "তুমি অনলাইনে আছো/আপনি অনলাইনে আছেন"),
    ("i am online", "আমি অনলাইনে আছি"),
    ("reply please", "উত্তর দাও/উত্তর দিন"),
    (
        "did you see my message",
        "আমার মেসেজ দেখেছো/আমার মেসেজ দেখেছেন",
    ),
    ("i saw your message", "তোমার মেসেজ দেখেছি/আপনার মেসেজ দেখেছি"),
    ("send it again", "আবার পাঠাও/আবার পাঠান"),
    ("send me the link", "লিংকটা আমাকে পাঠাও/লিংকটা আমাকে পাঠান"),
    ("send me your number", "তোমার নম্বরটা পাঠাও/আপনার নম্বরটা পাঠান"),
    ("call me later", "পরে আমাকে কল করো/পরে আমাকে কল করুন"),
    ("i will call you", "আমি তোমাকে কল করবো/আমি আপনাকে কল করবো"),
    ("can you hear me", "আমার কথা শুনতে পাচ্ছো/আমার কথা শুনতে পাচ্ছেন"),
    ("i can hear you", "তোমার কথা শুনতে পাচ্ছি/আপনার কথা শুনতে পাচ্ছি"),
    (
        "your voice is breaking",
        "তোমার আওয়াজ ভেঙে যাচ্ছে/আপনার আওয়াজ ভেঙে যাচ্ছে",
    ),
    ("turn on your camera", "তোমার ক্যামেরা চালু করো/আপনার ক্যামেরা চালু করুন"),
    (
        "share your screen",
        "তোমার স্ক্রিন শেয়ার করো/আপনার স্ক্রিন শেয়ার করুন",
    ),
    (
        "send a voice message",
        "একটা ভয়েস মেসেজ পাঠাও/একটা ভয়েস মেসেজ পাঠান",
    ),
    ("check your phone", "তোমার ফোনটা দেখো/আপনার ফোনটা দেখুন"),
    ("my battery is low", "আমার ব্যাটারি কমে গেছে"),
    ("my phone is charging", "আমার ফোন চার্জ হচ্ছে"),
    ("the network is bad", "নেটওয়ার্ক খারাপ"),
    ("i have no internet", "আমার ইন্টারনেট নেই"),
    ("add me to the group", "আমাকে গ্রুপে যোগ করো/আমাকে গ্রুপে যোগ করুন"),
    ("this is my new number", "এটা আমার নতুন নম্বর"),
    ("save my number", "আমার নম্বরটা সেভ করো/আমার নম্বরটা সেভ করুন"),
    ("what time is it", "কয়টা বাজে"),
    ("when will you come", "তুমি কখন আসবে/আপনি কখন আসবেন"),
    ("i will be late", "আমার দেরি হবে"),
    ("i am on my way", "আমি রাস্তায় আছি"),
    ("i have reached", "আমি পৌঁছে গেছি"),
    ("have you reached", "তুমি পৌঁছেছো/আপনি পৌঁছেছেন"),
    ("wait for me", "আমার জন্য অপেক্ষা করো/আমার জন্য অপেক্ষা করুন"),
    ("see you soon", "শীঘ্রই দেখা হবে"),
    ("see you in the evening", "সন্ধ্যায় দেখা হবে"),
    (
        "meet me tomorrow",
        "আগামীকাল আমার সঙ্গে দেখা করো/আগামীকাল আমার সঙ্গে দেখা করুন",
    ),
    ("i am free today", "আজ আমি ফাঁকা আছি"),
    ("i have work today", "আজ আমার কাজ আছে"),
    ("tomorrow is a holiday", "আগামীকাল ছুটি"),
    ("it is getting late", "দেরি হয়ে যাচ্ছে"),
    ("wake up", "ঘুম থেকে ওঠো/ঘুম থেকে উঠুন"),
    ("go to sleep", "ঘুমিয়ে পড়ো/ঘুমিয়ে পড়ুন"),
    ("i just woke up", "আমি মাত্র ঘুম থেকে উঠলাম"),
    ("i am going to sleep", "আমি ঘুমাতে যাচ্ছি"),
    ("where do you live", "তুমি কোথায় থাকো/আপনি কোথায় থাকেন"),
    ("i live in dhaka", "আমি ঢাকায় থাকি"),
    ("how far is it", "কত দূর"),
    ("come to my house", "আমার বাড়িতে এসো/আমার বাড়িতে আসুন"),
    ("i am at home", "আমি বাড়িতে আছি"),
    ("i am at the office", "আমি অফিসে আছি"),
    ("i am at the market", "আমি বাজারে আছি"),
    ("i am in the village", "আমি গ্রামে আছি"),
    ("the road is busy", "রাস্তায় অনেক ভিড়"),
    ("there is a traffic jam", "রাস্তায় জ্যাম আছে"),
    ("drive carefully", "সাবধানে চালাও/সাবধানে চালান"),
    ("have a safe journey", "যাত্রা শুভ হোক"),
    ("when is the bus", "বাস কখন"),
    ("i missed the bus", "আমি বাসটা মিস করেছি"),
    ("i am thirsty", "আমার তৃষ্ণা পেয়েছে"),
    ("have some tea", "চা খাও/চা খান"),
    ("lunch is ready", "দুপুরের খাবার তৈরি"),
    ("dinner is ready", "রাতের খাবার তৈরি"),
    ("the food is delicious", "খাবারটা খুব মজা"),
    ("i am full", "আমার পেট ভরে গেছে"),
    ("i am tired", "আমি ক্লান্ত"),
    ("i am sick", "আমি অসুস্থ"),
    ("i have a fever", "আমার জ্বর হয়েছে"),
    ("i have a headache", "আমার মাথা ব্যথা করছে"),
    ("take your medicine", "তোমার ওষুধ খাও/আপনার ওষুধ খান"),
    ("i feel better now", "এখন একটু ভালো লাগছে"),
    ("i am happy", "আমি খুশি"),
    ("i am sad", "আমার মন খারাপ"),
    ("i am angry", "আমার রাগ হয়েছে"),
    ("do not be angry", "রাগ করো না/রাগ করবেন না"),
    ("i am proud of you", "তোমাকে নিয়ে গর্ব হয়/আপনাকে নিয়ে গর্ব হয়"),
    ("that is great", "দারুণ তো"),
    ("that is bad", "এটা খারাপ হলো"),
    ("what happened", "কী হয়েছে"),
    ("nothing happened", "কিছু হয়নি"),
    ("everything is fine", "সব ঠিক আছে"),
    ("i hope so", "আশা করি তাই হবে"),
    ("how much is this", "এটার দাম কত"),
    ("it is too expensive", "এটা অনেক দামি"),
    ("send me the money", "টাকাটা আমাকে পাঠাও/টাকাটা আমাকে পাঠান"),
    ("i sent the money", "আমি টাকাটা পাঠিয়েছি"),
    ("did you get the money", "টাকাটা পেয়েছো/টাকাটা পেয়েছেন"),
    ("i need money", "আমার টাকা দরকার"),
    ("i will pay tomorrow", "আগামীকাল টাকা দেবো"),
    ("i am at work", "আমি কাজে আছি"),
    ("work is finished", "কাজ শেষ হয়েছে"),
    ("i have an exam tomorrow", "আগামীকাল আমার পরীক্ষা"),
    ("best of luck for the exam", "পরীক্ষার জন্য শুভকামনা"),
    ("i passed the exam", "আমি পরীক্ষায় পাস করেছি"),
    ("study well", "ভালো করে পড়ো/ভালো করে পড়ুন"),
    ("how is your mother", "তোমার মা কেমন আছেন/আপনার মা কেমন আছেন"),
    ("how is your father", "তোমার বাবা কেমন আছেন/আপনার বাবা কেমন আছেন"),
    ("give my regards", "আমার সালাম দিও/আমার সালাম দেবেন"),
    ("everyone is well", "সবাই ভালো আছে"),
    ("the children are fine", "বাচ্চারা ভালো আছে"),
    ("this is my friend", "এটা আমার বন্ধু"),
    ("we are friends", "আমরা বন্ধু"),
    ("it is raining", "বৃষ্টি হচ্ছে"),
    ("it is very hot today", "আজ অনেক গরম"),
    ("it is cold today", "আজ ঠান্ডা"),
    ("the power is out", "বিদ্যুৎ চলে গেছে"),
    ("the power is back", "বিদ্যুৎ এসেছে"),
    (
        "help me please",
        "দয়া করে আমাকে সাহায্য করো/দয়া করে আমাকে সাহায্য করুন",
    ),
    ("i need help", "আমার সাহায্য দরকার"),
    ("call the police", "পুলিশকে কল করো/পুলিশকে কল করুন"),
    ("call an ambulance", "অ্যাম্বুলেন্স ডাকো/অ্যাম্বুলেন্স ডাকুন"),
    ("where is the hospital", "হাসপাতাল কোথায়"),
    ("stay safe", "নিরাপদে থেকো/নিরাপদে থাকুন"),
    ("i do not know", "আমি জানি না"),
    ("i know", "আমি জানি"),
    ("maybe tomorrow", "হয়তো আগামীকাল"),
    ("as you wish", "তোমার ইচ্ছা/আপনার ইচ্ছা"),
    ("whatever you say", "তুমি যা বলো/আপনি যা বলেন"),
    ("tell me the truth", "সত্যি কথা বলো/সত্যি কথা বলুন"),
    ("believe me", "আমাকে বিশ্বাস করো/আমাকে বিশ্বাস করুন"),
    ("i trust you", "আমি তোমাকে বিশ্বাস করি/আমি আপনাকে বিশ্বাস করি"),
    ("do not forget", "ভুলে যেও না/ভুলে যাবেন না"),
    ("i remember", "আমার মনে আছে"),
    ("i forgot", "আমি ভুলে গেছি"),
    ("remind me later", "পরে মনে করিয়ে দিও/পরে মনে করিয়ে দেবেন"),
    ("listen to me", "আমার কথা শোনো/আমার কথা শুনুন"),
    ("look at this", "এটা দেখো/এটা দেখুন"),
    ("what do you think", "তুমি কী মনে করো/আপনি কী মনে করেন"),
    ("i think so", "আমারও তাই মনে হয়"),
    ("in my opinion", "আমার মতে"),
    ("for example", "উদাহরণস্বরূপ"),
    ("by the way", "আচ্ছা, আরেকটা কথা"),
    ("first of all", "সবার আগে"),
    ("at last", "অবশেষে"),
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
    ("online", "online"),
    ("message", "message"),
    ("uttor", "reply/answer"),
    ("awaj", "voice/sound"),
    ("venge", "breaking"),
    ("jacche", "going"),
    ("chalu", "on/started"),
    ("share", "share"),
    ("kom", "low/less"),
    ("nai", "no/not (none)"),
    ("group", "group"),
    ("add", "add"),
    ("eta", "this"),
    ("number", "number"),
    ("koyta", "how many (time)"),
    ("baje", "o'clock"),
    ("asbe", "will come"),
    ("deri", "late"),
    ("rastay", "on the road"),
    ("pouche", "reached"),
    ("gechi", "have gone"),
    ("shighroi", "soon"),
    ("shondhay", "in the evening"),
    ("faka", "free/empty"),
    ("chuti", "holiday/leave"),
    ("ghumate", "to sleep"),
    ("matro", "just now"),
    ("uthlam", "woke up"),
    ("dhakay", "in Dhaka"),
    ("koto", "how much"),
    ("dur", "far"),
    ("barite", "at home"),
    ("jam", "traffic jam"),
    ("chalao", "drive"),
    ("jatra", "journey"),
    ("bus", "bus"),
    ("trishna", "thirst"),
    ("dupurer", "of noon/lunch"),
    ("toiri", "ready"),
    ("khabarta", "the food"),
    ("pet", "stomach"),
    ("vore", "filled"),
    ("jor", "fever"),
    ("matha", "head"),
    ("betha", "pain"),
    ("oshudh", "medicine"),
    ("lagche", "feeling"),
    ("khushi", "happy"),
    ("mon", "mind/heart"),
    ("darun", "great"),
    ("hoyni", "did not happen"),
    ("etar", "of this"),
    ("dami", "expensive"),
    ("takata", "the money"),
    ("pathiyechi", "have sent"),
    ("peyecho", "have got"),
    ("dibo", "will give"),
    ("porikkha", "exam"),
    ("porikkhar", "of the exam"),
    ("pass", "pass"),
    ("korechi", "have done"),
    ("poro", "study/read"),
    ("dio", "give"),
    ("bacchara", "the children"),
    ("biddut", "electricity"),
    ("esheche", "has come"),
    ("police", "police"),
    ("ambulance", "ambulance"),
    ("hospital", "hospital"),
    ("nirapode", "safely"),
    ("iccha", "wish"),
    ("shotti", "true"),
    ("bishwas", "trust/belief"),
    ("vule", "forgetting"),
    ("jeo", "go"),
    ("koriye", "making done"),
    ("mote", "in opinion"),
    ("oporahno", "afternoon"),
    ("kamona", "wish"),
    ("dukkhito", "sorry"),
    ("maaf", "forgiveness"),
    ("korben", "do (polite)"),
    ("oboshshoi", "of course"),
    ("poribar", "family"),
    ("ajker", "today's"),
    ("gelo", "went"),
    ("khobor", "news"),
    ("noboborsho", "new year"),
    ("linkta", "the link"),
    ("numberta", "the number"),
];

/// Romanised-Bangla phrases -> English, matched the same way.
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
    ("shubho oporahno", "Good afternoon"),
    ("shubho kamona", "Best wishes"),
    ("taratari sustho hoye otho", "Get well soon"),
    ("ami dukkhito", "I am sorry"),
    ("maaf korben", "Excuse me"),
    ("oboshshoi", "Of course"),
    ("na dhonnobad", "No thanks"),
    ("onek din dekha nai", "Long time no see"),
    ("tomar poribar kemon ache", "How is your family?"),
    ("ajker din kemon gelo", "How was your day?"),
    ("notun ki khobor", "What is new?"),
    ("eid mubarak", "Eid Mubarak"),
    ("shubho noboborsho", "Happy New Year"),
    ("tumi online acho", "Are you online?"),
    ("ami online achi", "I am online"),
    ("uttor dao", "Reply please"),
    ("amar message dekhecho", "Did you see my message?"),
    ("abar pathao", "Send it again"),
    ("linkta pathao", "Send the link"),
    ("tomar numberta pathao", "Send me your number"),
    ("pore call koro", "Call me later"),
    ("ami tomake call korbo", "I will call you"),
    ("amar kotha shunte paccho", "Can you hear me?"),
    ("awaj venge jacche", "Your voice is breaking"),
    ("camera chalu koro", "Turn on your camera"),
    ("screen share koro", "Share your screen"),
    ("voice message pathao", "Send a voice message"),
    ("battery kom", "Battery is low"),
    ("phone charge hocche", "Phone is charging"),
    ("network kharap", "The network is bad"),
    ("internet nai", "No internet"),
    ("amake group e add koro", "Add me to the group"),
    ("eta amar notun number", "This is my new number"),
    ("koyta baje", "What time is it?"),
    ("tumi kokhon asbe", "When will you come?"),
    ("amar deri hobe", "I will be late"),
    ("ami rastay achi", "I am on my way"),
    ("ami pouche gechi", "I have reached"),
    ("tumi pouchecho", "Have you reached?"),
    ("amar jonno opekkha koro", "Wait for me"),
    ("shighroi dekha hobe", "See you soon"),
    ("shondhay dekha hobe", "See you in the evening"),
    ("aj ami faka achi", "I am free today"),
    ("kal chuti", "Tomorrow is a holiday"),
    ("deri hoye jacche", "It is getting late"),
    ("ghum theke otho", "Wake up"),
    ("ghumiye poro", "Go to sleep"),
    ("ami matro uthlam", "I just woke up"),
    ("ami ghumate jacchi", "I am going to sleep"),
    ("tumi kothay thako", "Where do you live?"),
    ("ami dhakay thaki", "I live in Dhaka"),
    ("koto dur", "How far is it?"),
    ("amar barite eso", "Come to my house"),
    ("ami barite achi", "I am at home"),
    ("ami office e achi", "I am at the office"),
    ("ami bazar e achi", "I am at the market"),
    ("ami gram e achi", "I am in the village"),
    ("rastay jam ache", "There is a traffic jam"),
    ("sabdhane chalao", "Drive carefully"),
    ("jatra shubho hok", "Have a safe journey"),
    ("bus kokhon", "When is the bus?"),
    ("amar trishna peyeche", "I am thirsty"),
    ("cha khao", "Have some tea"),
    ("dupurer khabar toiri", "Lunch is ready"),
    ("rater khabar toiri", "Dinner is ready"),
    ("khabarta khub moja", "The food is delicious"),
    ("pet vore geche", "I am full"),
    ("ami klanto", "I am tired"),
    ("ami osustho", "I am sick"),
    ("amar jor hoyeche", "I have a fever"),
    ("matha betha korche", "I have a headache"),
    ("oshudh khao", "Take your medicine"),
    ("ekhon valo lagche", "I feel better now"),
    ("ami khushi", "I am happy"),
    ("amar mon kharap", "I am sad"),
    ("amar rag hoyeche", "I am angry"),
    ("rag koro na", "Do not be angry"),
    ("darun to", "That is great"),
    ("ki hoyeche", "What happened?"),
    ("kichu hoyni", "Nothing happened"),
    ("sob thik ache", "Everything is fine"),
    ("etar dam koto", "How much is this?"),
    ("eta onek dami", "It is too expensive"),
    ("takata pathao", "Send me the money"),
    ("ami takata pathiyechi", "I sent the money"),
    ("takata peyecho", "Did you get the money?"),
    ("amar taka dorkar", "I need money"),
    ("kal taka dibo", "I will pay tomorrow"),
    ("ami kaj e achi", "I am at work"),
    ("kaj shesh hoyeche", "Work is finished"),
    ("kal amar porikkha", "I have an exam tomorrow"),
    ("porikkhar jonno shubho kamona", "Best of luck for the exam"),
    ("ami pass korechi", "I passed the exam"),
    ("valo kore poro", "Study well"),
    ("tomar ma kemon achen", "How is your mother?"),
    ("tomar baba kemon achen", "How is your father?"),
    ("amar salam dio", "Give my regards"),
    ("sobai valo ache", "Everyone is well"),
    ("bacchara valo ache", "The children are fine"),
    ("eta amar bondhu", "This is my friend"),
    ("amra bondhu", "We are friends"),
    ("brishti hocche", "It is raining"),
    ("aj onek gorom", "It is very hot today"),
    ("aj thanda", "It is cold today"),
    ("biddut chole geche", "The power is out"),
    ("biddut esheche", "The power is back"),
    ("amake sahajjo koro", "Help me please"),
    ("amar sahajjo dorkar", "I need help"),
    ("police ke call koro", "Call the police"),
    ("ambulance dako", "Call an ambulance"),
    ("hospital kothay", "Where is the hospital?"),
    ("nirapode thako", "Stay safe"),
    ("ami jani na", "I do not know"),
    ("hoyto kal", "Maybe tomorrow"),
    ("tomar iccha", "As you wish"),
    ("shotti kotha bolo", "Tell me the truth"),
    ("amake bishwas koro", "Believe me"),
    ("ami tomake bishwas kori", "I trust you"),
    ("vule jeo na", "Do not forget"),
    ("amar mone ache", "I remember"),
    ("ami vule gechi", "I forgot"),
    ("pore mone koriye dio", "Remind me later"),
    ("amar kotha shuno", "Listen to me"),
    ("eta dekho", "Look at this"),
    ("tumi ki mone koro", "What do you think?"),
    ("amar mote", "In my opinion"),
];

fn is_bengali(ch: char) -> bool {
    ('\u{0980}'..='\u{09ff}').contains(&ch)
}

/// Letter-bearing tokens, punctuation trimmed. Numbers, emoji
/// and links carry no dictionary meaning and are skipped, so
/// coverage is about words only.
fn tokens(text: &str) -> Vec<String> {
    text.split_whitespace()
        // Bengali combining marks (া ি য় ং ...) are not
        // `is_alphabetic`, so trimming on that alone would
        // mutilate words like কোথায় -> কোথায.
        .map(|raw| {
            raw.trim_matches(|ch: char| !ch.is_alphabetic() && !is_bengali(ch))
                .to_string()
        })
        .filter(|token| token.chars().any(char::is_alphabetic))
        .filter(|token| !token.contains("://"))
        .collect()
}

/// Phrase candidates for one direction: source token
/// sequence -> meaning. Bengali variants (`তুমি কোথায়/আপনি
/// কোথায়`) become separate candidates, but single-token
/// Bengali variants are dropped: `কেমন আছো/আছেন` must not
/// turn every lone `আছেন` into "how are you".
fn phrase_candidates(direction: Direction) -> Vec<(Vec<String>, &'static str)> {
    match direction {
        Direction::EnToBn => PHRASES
            .iter()
            .map(|(en, bn)| (en.split_whitespace().map(str::to_string).collect(), *bn))
            .collect(),
        Direction::BnToEn => PHRASES
            .iter()
            .flat_map(|(en, bn)| {
                bn.split('/').filter_map(move |variant| {
                    let seq: Vec<String> = variant.split_whitespace().map(str::to_string).collect();
                    (seq.len() >= 2).then_some((seq, *en))
                })
            })
            .collect(),
        Direction::RomanBnToEn => ROMAN_PHRASES
            .iter()
            .map(|(roman, en)| (roman.split_whitespace().map(str::to_string).collect(), *en))
            .collect(),
        Direction::Unknown => Vec::new(),
    }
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

    // Embedded phrase scan: greedy longest phrase match at
    // each position, so "hi, how are you today" glosses the
    // phrase as one row instead of three loose words. Words
    // covered by a phrase count as known; the rest gloss
    // word by word exactly as before.
    let lowered: Vec<String> = words.iter().map(|word| word.to_lowercase()).collect();
    let candidates = phrase_candidates(direction);
    let mut rows: Vec<GlossRow> = Vec::new();
    let mut phrase: Option<String> = None;
    let mut known = 0usize;
    let mut index = 0usize;
    while index < words.len() {
        let best = candidates
            .iter()
            .filter(|(seq, _)| {
                !seq.is_empty()
                    && index + seq.len() <= words.len()
                    && seq[0] == lowered[index]
                    && seq
                        .iter()
                        .enumerate()
                        .all(|(offset, token)| *token == lowered[index + offset])
            })
            .max_by_key(|(seq, _)| seq.len());
        if let Some((seq, meaning)) = best {
            if phrase.is_none() {
                phrase = Some((*meaning).to_string());
            }
            known += seq.len();
            rows.push(GlossRow {
                word: words[index..index + seq.len()].join(" "),
                meaning: (*meaning).to_string(),
                state: "phrase",
            });
            index += seq.len();
            continue;
        }
        let word = &words[index];
        let lower = &lowered[index];
        let (meaning, state) = match direction {
            Direction::EnToBn => match lookup_en(lower) {
                Some(meaning) => (meaning.to_string(), "known"),
                None => match stem_en(lower) {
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
            Direction::RomanBnToEn => match lookup_roman(lower) {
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
        index += 1;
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
            " · বাক্যাংশ মিলেছে"
        } else {
            " · phrase matched"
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
            let _ = write!(out, "{} → ?\n", row.word);
        } else {
            let _ = write!(out, "{} → {}\n", row.word, row.meaning);
        }
    }
    out.trim_end().to_string()
}

/// One compose suggestion chip. Tapping it replaces the
/// span `draft[replace_start..replace_end]` (which must
/// still equal `expected`, so a stale chip can never eat
/// newer typing) with `insert`; text after the span — the
/// rest of a mid-text edit — is preserved untouched.
/// `kind` is `"phrase"`, `"translate"` or `"complete"` for
/// styling only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ComposeSuggestion {
    pub insert: String,
    pub label: String,
    pub meaning: String,
    pub kind: &'static str,
    pub expected: String,
    pub replace_start: usize,
    pub replace_end: usize,
}

/// Display window for the chip row. This bounds one
/// keystroke's rendering, not the dictionary: every table
/// entry is searched, the best-ranked matches are shown,
/// and typing one more letter re-ranks the full set.
const MAX_COMPOSE_CHIPS: usize = 18;

/// Byte spans of letter-bearing tokens (punctuation trimmed,
/// Bengali combining marks kept), in draft order.
fn token_spans(text: &str) -> Vec<(usize, usize, String)> {
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    for (index, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if let Some(begin) = start.take() {
                spans.push((begin, index));
            }
        } else if start.is_none() {
            start = Some(index);
        }
    }
    if let Some(begin) = start {
        spans.push((begin, text.len()));
    }
    spans
        .into_iter()
        .filter_map(|(begin, end)| {
            let raw = &text[begin..end];
            let lead = raw
                .char_indices()
                .find(|(_, ch)| ch.is_alphabetic() || is_bengali(*ch))
                .map_or(raw.len(), |(offset, _)| offset);
            let trail = raw
                .char_indices()
                .rev()
                .find(|(_, ch)| ch.is_alphabetic() || is_bengali(*ch))
                .map_or(0, |(offset, ch)| offset + ch.len_utf8());
            (lead < trail).then(|| (begin + lead, begin + trail, raw[lead..trail].to_string()))
        })
        .filter(|(_, _, token)| !token.contains("://"))
        .collect()
}

/// A gloss cleaned for insertion into a message: first
/// variant only, no parenthetical note (`you (polite)`
/// inserts as `you`; the full gloss stays on the chip).
fn clean_insert(meaning: &str) -> String {
    let first = meaning.split('/').next().unwrap_or(meaning).trim();
    first.split(" (").next().unwrap_or(first).trim().to_string()
}

fn capitalised(text: &str, capitalise: bool) -> String {
    if !capitalise {
        return text.to_string();
    }
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Ranked compose suggestions for a draft whose cursor is
/// at the end (the common typing case).
pub(crate) fn compose_suggestions(draft: &str) -> Vec<ComposeSuggestion> {
    compose_suggestions_at(draft, draft.len())
}

/// Ranked compose suggestions for the word at `cursor`
/// (a byte offset into `draft`, snapped down to a char
/// boundary and clamped to the draft): phrase completions,
/// exact-word translation, and dictionary prefix
/// completions, in English, Bengali and Banglish. Pure and
/// on-device, like the gloss; unknown text simply yields
/// no chips, never a guessed word.
///
/// Mid-text cursor: suggestions key off the text up to the
/// cursor, and every chip's replace span ends at or before
/// the cursor, so applying one never touches the text
/// after it. A cursor strictly inside a word expands to
/// that whole word — tapping a chip fixes the word the
/// cursor is in, not just the typed prefix of it. A cursor
/// at a word boundary (just after a space, before the next
/// word) keys off the preceding text instead, so phrase
/// continuation still works mid-text.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn compose_suggestions_at(draft: &str, cursor: usize) -> Vec<ComposeSuggestion> {
    let mut cursor = cursor.min(draft.len());
    while !draft.is_char_boundary(cursor) {
        cursor -= 1;
    }
    // Cursor strictly inside a token: suggest for the
    // whole token and replace all of it.
    let effective_end = token_spans(draft)
        .into_iter()
        .find(|(begin, end, _)| *begin < cursor && cursor < *end)
        .map_or(cursor, |(_, end, _)| end);
    let prefix = &draft[..effective_end];
    let spans = token_spans(prefix);
    let Some((_, last_end, last)) = spans.last() else {
        return Vec::new();
    };
    let after_space = prefix.ends_with(char::is_whitespace);
    if !after_space && *last_end != prefix.len() {
        // Draft ends in punctuation/emoji: sentence is done.
        return Vec::new();
    }
    let bengali = last.chars().any(is_bengali);
    let lower: Vec<String> = spans
        .iter()
        .map(|(_, _, token)| token.to_lowercase())
        .collect();
    let partial = lower.last().cloned().unwrap_or_default();
    let capitalise = last.chars().next().is_some_and(char::is_uppercase);
    // Latin context: whichever table the draft already hits
    // more ranks first, the other still shows.
    let en_hits = lower
        .iter()
        .filter(|token| lookup_en(token).is_some())
        .count();
    let roman_hits = lower
        .iter()
        .filter(|token| lookup_roman(token).is_some())
        .count();
    let roman_first = roman_hits > en_hits;

    // (rank, suggestion); lower rank first.
    let mut ranked: Vec<(i32, ComposeSuggestion)> = Vec::new();
    let mut push = |rank: i32, suggestion: ComposeSuggestion| {
        if suggestion.insert.is_empty()
            || ranked
                .iter()
                .any(|(_, kept)| kept.insert == suggestion.insert && kept.kind == suggestion.kind)
        {
            return;
        }
        ranked.push((rank, suggestion));
    };

    // Phrase completion / whole-phrase translation. The
    // matched suffix may be complete tokens (draft ends in
    // a space, or the whole phrase is typed) or end in a
    // partial token.
    let mut phrase_sources: Vec<(Vec<String>, String, i32)> = Vec::new();
    if bengali {
        for (en, bn) in PHRASES {
            for variant in bn.split('/') {
                let seq: Vec<String> = variant.split_whitespace().map(str::to_string).collect();
                if seq.len() >= 2 {
                    phrase_sources.push((seq, (*en).to_string(), 0));
                }
            }
        }
    } else {
        let (en_rank, roman_rank) = if roman_first { (6, 0) } else { (0, 6) };
        for (en, bn) in PHRASES {
            phrase_sources.push((
                en.split_whitespace().map(str::to_string).collect(),
                (*bn).to_string(),
                en_rank,
            ));
        }
        for (roman, en) in ROMAN_PHRASES {
            phrase_sources.push((
                roman.split_whitespace().map(str::to_string).collect(),
                (*en).to_string(),
                roman_rank,
            ));
        }
    }
    for (seq, meaning, table_rank) in &phrase_sources {
        let max_match = seq.len().min(spans.len());
        for matched in 1..=max_match {
            let offset = spans.len() - matched;
            let head_exact =
                (0..matched.saturating_sub(1)).all(|i| lower[offset + i] == seq[i].to_lowercase());
            if !head_exact {
                continue;
            }
            let tail = &seq[matched - 1];
            let tail_lower = tail.to_lowercase();
            let tail_ok = if after_space {
                partial == tail_lower
            } else {
                tail_lower.starts_with(&partial)
            };
            if !tail_ok || (matched == 1 && partial.chars().count() < 3 && !bengali) {
                continue;
            }
            let replace_start = spans[offset].0;
            let expected = draft[replace_start..effective_end].to_string();
            if matched == seq.len() && (after_space || partial == tail_lower) {
                // Whole phrase typed: offer its translation.
                for variant in meaning.split('/') {
                    let insert = clean_insert(variant);
                    push(
                        *table_rank,
                        ComposeSuggestion {
                            label: insert.clone(),
                            insert,
                            meaning: seq.join(" "),
                            kind: "translate",
                            expected: expected.clone(),
                            replace_start,
                            replace_end: effective_end,
                        },
                    );
                }
            } else {
                // Partial tail (even when every phrase token
                // is present, e.g. "kemon ac") or missing
                // tail tokens: complete the whole phrase.
                let insert = capitalised(&seq.join(" "), capitalise && matched == spans.len());
                #[expect(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
                // token count is tiny
                push(
                    10 + table_rank + (seq.len() - matched) as i32,
                    ComposeSuggestion {
                        label: insert.clone(),
                        insert,
                        meaning: meaning.clone(),
                        kind: "phrase",
                        expected,
                        replace_start,
                        replace_end: effective_end,
                    },
                );
            }
        }
    }

    if !after_space {
        let replace_start = spans.last().map_or(0, |(begin, _, _)| *begin);
        let expected = draft[replace_start..effective_end].to_string();
        let mut word = |rank: i32, insert: String, meaning: String, kind: &'static str| {
            push(
                rank,
                ComposeSuggestion {
                    label: insert.clone(),
                    insert,
                    meaning,
                    kind,
                    expected: expected.clone(),
                    replace_start,
                    replace_end: effective_end,
                },
            );
        };
        if bengali {
            if let Some(meaning) = lookup_bn(last) {
                word(20, clean_insert(meaning), last.clone(), "translate");
            }
            for (en, bn) in WORDS {
                for variant in bn.split('/') {
                    if !variant.contains(char::is_whitespace)
                        && variant.starts_with(last.as_str())
                        && variant != last
                    {
                        word(30, variant.to_string(), (*en).to_string(), "complete");
                    }
                }
            }
            for (bn, en) in BN_WORDS {
                if bn.starts_with(last.as_str()) && *bn != last {
                    word(40, (*bn).to_string(), (*en).to_string(), "complete");
                }
            }
        } else {
            let (en_rank, roman_rank) = if roman_first { (26, 20) } else { (20, 26) };
            if let Some(meaning) = lookup_en(&partial) {
                for variant in meaning.split('/') {
                    word(20, clean_insert(variant), partial.clone(), "translate");
                }
            }
            if let Some(meaning) = lookup_roman(&partial) {
                word(
                    roman_rank,
                    clean_insert(meaning),
                    partial.clone(),
                    "translate",
                );
            }
            if partial.chars().count() >= 2 {
                for (en, bn) in WORDS {
                    if en.starts_with(&partial) && *en != partial {
                        word(
                            en_rank + 10,
                            capitalised(en, capitalise),
                            (*bn).to_string(),
                            "complete",
                        );
                    }
                }
                for (roman, en) in ROMAN_WORDS {
                    if roman.starts_with(&partial) && *roman != partial {
                        word(
                            roman_rank + 10,
                            capitalised(roman, capitalise),
                            (*en).to_string(),
                            "complete",
                        );
                    }
                }
                for (en, bn) in EN_WORDS_EXTRA {
                    if en.starts_with(&partial) && *en != partial {
                        word(
                            en_rank + 20,
                            capitalised(en, capitalise),
                            (*bn).to_string(),
                            "complete",
                        );
                    }
                }
            }
        }
    }

    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.insert.chars().count().cmp(&b.1.insert.chars().count()))
            .then_with(|| a.1.insert.cmp(&b.1.insert))
    });
    ranked
        .into_iter()
        .take(MAX_COMPOSE_CHIPS)
        .map(|(_, suggestion)| suggestion)
        .collect()
}

/// Apply one chip to the draft, returning the new draft
/// and the cursor byte offset to place after the inserted
/// text. Returns `None` when the chip is stale (the span
/// it was rendered for no longer holds `expected`), so
/// newer typing is never overwritten. Text after the span
/// is preserved exactly; a separator space is added only
/// when the following text does not already start with
/// whitespace or closing punctuation, and the cursor lands
/// after that separator (or after one existing whitespace
/// character) so typing continues where the chip left off.
pub(crate) fn apply_compose_suggestion(
    draft: &str,
    insert: &str,
    replace_start: usize,
    replace_end: usize,
    expected: &str,
) -> Option<(String, usize)> {
    if replace_start > replace_end
        || replace_end > draft.len()
        || !draft.is_char_boundary(replace_start)
        || !draft.is_char_boundary(replace_end)
        || &draft[replace_start..replace_end] != expected
        || insert.is_empty()
    {
        return None;
    }
    let suffix = &draft[replace_end..];
    let (separator, cursor) = match suffix.chars().next() {
        None => (" ", replace_start + insert.len() + 1),
        Some(first) if first.is_whitespace() => {
            ("", replace_start + insert.len() + first.len_utf8())
        }
        Some(first) if ".,!?;:%)]}।…\"\u{2019}".contains(first) => {
            ("", replace_start + insert.len())
        }
        Some(_) => (" ", replace_start + insert.len() + 1),
    };
    Some((
        format!("{}{insert}{separator}{suffix}", &draft[..replace_start]),
        cursor,
    ))
}

/// Re-rank chips for `draft` at the composer's cursor.
/// `cursor`/`anchor` are the `TextInput` byte offsets; a
/// negative cursor means "end of draft" (programmatic
/// edits such as emoji insertion), and a non-empty
/// selection (cursor != anchor) shows no chips, so a chip
/// tap can never replace a selection by surprise.
fn refresh_compose_chips(app: &AppWindow, draft: &str, cursor: i32, anchor: i32) {
    let selecting = cursor >= 0 && anchor >= 0 && cursor != anchor;
    let suggestions = if selecting {
        Vec::new()
    } else if let Ok(cursor) = usize::try_from(cursor) {
        compose_suggestions_at(draft, cursor)
    } else {
        compose_suggestions(draft)
    };
    let items: Vec<TranslateChipItem> = suggestions
        .into_iter()
        .map(|chip| TranslateChipItem {
            insert: SharedString::from(chip.insert),
            label: SharedString::from(chip.label),
            meaning: SharedString::from(chip.meaning),
            kind: SharedString::from(chip.kind),
            expected: SharedString::from(chip.expected),
            replace_start: i32::try_from(chip.replace_start).unwrap_or(i32::MAX),
            replace_end: i32::try_from(chip.replace_end).unwrap_or(i32::MAX),
        })
        .collect();
    app.set_translate_chips(ModelRc::new(VecModel::from(items)));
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
    // Compose suggestion chips: re-ranked on every edit and
    // every cursor move (mid-text edits included), applied
    // only while the draft still matches the chip. The
    // apply callback returns the new cursor byte offset
    // (or -1 when the chip was stale) so the Slint side can
    // place the cursor after the inserted text.
    let weak: Weak<AppWindow> = app.as_weak();
    app.on_compose_draft_changed(move |draft, cursor, anchor| {
        if let Some(app) = weak.upgrade() {
            // Signal composer: whitespace-only draft keeps the
            // mic/camera row; Send appears only for real text.
            app.set_composer_sendable(!draft.trim().is_empty());
            refresh_compose_chips(&app, draft.as_str(), cursor, anchor);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    app.on_apply_translate_chip(
        move |insert, replace_start, replace_end, expected, cursor, anchor| {
            let Some(app) = weak.upgrade() else {
                return -1;
            };
            let draft = app.get_message_input().to_string();
            let start = usize::try_from(replace_start).unwrap_or(usize::MAX);
            let end = usize::try_from(replace_end).unwrap_or(usize::MAX);
            match apply_compose_suggestion(&draft, insert.as_str(), start, end, expected.as_str()) {
                Some((next, new_cursor)) => {
                    app.set_composer_sendable(!next.trim().is_empty());
                    app.set_message_input(SharedString::from(next.clone()));
                    let new_cursor_i32 = i32::try_from(new_cursor).unwrap_or(i32::MAX);
                    refresh_compose_chips(&app, &next, new_cursor_i32, new_cursor_i32);
                    new_cursor_i32
                }
                None => {
                    refresh_compose_chips(&app, &draft, cursor, anchor);
                    -1
                }
            }
        },
    );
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
    fn embedded_phrases_match_inside_a_message() {
        // Phrase need not be the whole message any more.
        let result = gloss("hi friend, how are you today");
        assert_eq!(result.direction, Direction::EnToBn);
        assert_eq!(result.phrase.as_deref(), Some("কেমন আছো/আছেন"));
        let phrase_row = result
            .rows
            .iter()
            .find(|row| row.state == "phrase")
            .expect("embedded phrase row");
        assert_eq!(phrase_row.word, "how are you");
        assert_eq!(result.total, 6);
        // Longest match wins over its own prefix phrase.
        let result = gloss("thank you very much friend");
        assert_eq!(result.phrase.as_deref(), Some("অনেক ধন্যবাদ"));
        assert_eq!(result.rows[0].word, "thank you very much");
        // Banglish embedded phrase, rest word-glossed.
        let result = gloss("bhai, tumi online acho ki");
        assert_eq!(result.direction, Direction::RomanBnToEn);
        assert_eq!(result.phrase.as_deref(), Some("Are you online?"));
        assert_eq!(result.known, result.total);
        // Bengali phrase variant matches back to English.
        let result = gloss("আসসালামু আলাইকুম, আপনি কোথায় এখন");
        assert_eq!(result.direction, Direction::BnToEn);
        assert!(
            result
                .rows
                .iter()
                .any(|row| row.state == "phrase" && row.meaning == "where are you"),
            "rows: {:?}",
            result.rows
        );
        // A lone single-token variant is not a phrase:
        // আছেন alone must not become "how are you".
        let result = gloss("আছেন");
        assert!(result.rows.iter().all(|row| row.state != "phrase"));
    }

    #[test]
    fn phrase_tables_have_no_duplicate_keys() {
        for (index, (en, _)) in PHRASES.iter().enumerate() {
            assert!(
                PHRASES[..index].iter().all(|(other, _)| other != en),
                "duplicate English phrase: {en}"
            );
        }
        for (index, (roman, _)) in ROMAN_PHRASES.iter().enumerate() {
            assert!(
                ROMAN_PHRASES[..index]
                    .iter()
                    .all(|(other, _)| other != roman),
                "duplicate roman phrase: {roman}"
            );
        }
        assert!(PHRASES.len() >= 200, "phrases: {}", PHRASES.len());
        assert!(
            ROMAN_PHRASES.len() >= 170,
            "roman phrases: {}",
            ROMAN_PHRASES.len()
        );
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

    #[test]
    fn compose_chips_complete_translate_and_phrase() {
        // English partial: phrase + word completions, glossed.
        let chips = compose_suggestions("tha");
        assert!(
            chips
                .iter()
                .any(|chip| chip.insert == "thank you" && chip.kind == "phrase"),
            "chips: {chips:?}"
        );
        assert!(
            chips
                .iter()
                .any(|chip| chip.insert == "thanks" && chip.meaning == "ধন্যবাদ"),
            "chips: {chips:?}"
        );
        // Exact English word: translation chip inserts Bengali.
        let chips = compose_suggestions("hi, thanks");
        assert_eq!(chips[0].insert, "ধন্যবাদ");
        assert_eq!(chips[0].kind, "translate");
        assert_eq!(chips[0].expected, "thanks");
        // Variants are separate chips, never "তুমি/আপনি" typed.
        let chips = compose_suggestions("you");
        assert!(chips.iter().any(|chip| chip.insert == "তুমি"));
        assert!(chips.iter().any(|chip| chip.insert == "আপনি"));
        assert!(chips.iter().all(|chip| !chip.insert.contains('/')));
        // Banglish phrase completion from a partial tail.
        let chips = compose_suggestions("kemon ac");
        assert!(
            chips.iter().any(|chip| chip.insert == "kemon acho"),
            "chips: {chips:?}"
        );
        // After a space, phrase continuation still suggests.
        let chips = compose_suggestions("how are ");
        assert!(
            chips.iter().any(|chip| chip.insert == "how are you"),
            "chips: {chips:?}"
        );
        // Bengali partial completes from the curated table.
        let chips = compose_suggestions("আমি ভাল");
        assert!(
            chips
                .iter()
                .any(|chip| chip.insert == "ভালো" && chip.meaning == "good"),
            "chips: {chips:?}"
        );
        // Unknown text and finished sentences: no guessing.
        assert!(compose_suggestions("xyzqq").is_empty());
        assert!(compose_suggestions("thanks!").is_empty());
        assert!(compose_suggestions("").is_empty());
    }

    #[test]
    fn compose_chip_apply_replaces_only_the_matched_suffix() {
        let chips = compose_suggestions("hi, tha");
        let chip = chips
            .iter()
            .find(|chip| chip.insert == "thank you")
            .expect("phrase chip");
        assert_eq!(
            apply_compose_suggestion(
                "hi, tha",
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            ),
            Some(("hi, thank you ".to_string(), "hi, thank you ".len()))
        );
        // Stale chip (the span's text changed) refuses to
        // overwrite newer typing.
        assert_eq!(
            apply_compose_suggestion(
                "hi, xyz",
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            ),
            None
        );
        assert_eq!(apply_compose_suggestion("hi", "x", 99, 99, "hi"), None);
        assert_eq!(apply_compose_suggestion("hi", "x", 2, 1, ""), None);
    }

    #[test]
    fn compose_chips_follow_a_mid_text_cursor() {
        // Cursor after a partial word, more text after it:
        // chips key off the partial, apply preserves the
        // following text and lands the cursor after the
        // inserted phrase plus the existing space.
        let draft = "hi tha friend";
        let chips = compose_suggestions_at(draft, 6);
        let chip = chips
            .iter()
            .find(|chip| chip.insert == "thank you")
            .expect("phrase chip mid-text");
        assert_eq!(chip.expected, "tha");
        assert_eq!((chip.replace_start, chip.replace_end), (3, 6));
        assert_eq!(
            apply_compose_suggestion(
                draft,
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            ),
            Some(("hi thank you friend".to_string(), "hi thank you ".len()))
        );
        // Cursor inside a word expands to the whole word:
        // the chip translates "thanks", not the "tha" prefix,
        // and the tail of the word is not left behind.
        let draft = "hi thanks friend";
        let chips = compose_suggestions_at(draft, 6);
        let chip = chips.first().expect("translate chip inside word");
        assert_eq!(chip.insert, "ধন্যবাদ");
        assert_eq!(chip.expected, "thanks");
        assert_eq!(
            apply_compose_suggestion(
                draft,
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            )
            .map(|(next, _)| next),
            Some("hi ধন্যবাদ friend".to_string())
        );
        // Cursor at a word boundary keys off the preceding
        // text: no chip for the following word yet.
        assert!(compose_suggestions_at("hi thanks", 3).is_empty());
        // Phrase completion mid-text, cursor before and
        // after the space following the matched head.
        for cursor in [7, 8] {
            let draft = "how are friend";
            let chips = compose_suggestions_at(draft, cursor);
            let chip = chips
                .iter()
                .find(|chip| chip.insert == "how are you")
                .expect("phrase completion mid-text");
            assert_eq!(
                apply_compose_suggestion(
                    draft,
                    &chip.insert,
                    chip.replace_start,
                    chip.replace_end,
                    &chip.expected
                )
                .map(|(next, _)| next),
                Some("how are you friend".to_string()),
                "cursor {cursor}"
            );
        }
        // Bengali partial mid-text keeps the following word.
        let draft = "আমি ভাল বন্ধু";
        let cursor = "আমি ভাল".len();
        let chips = compose_suggestions_at(draft, cursor);
        let chip = chips
            .iter()
            .find(|chip| chip.insert == "ভালো")
            .expect("Bengali completion mid-text");
        assert_eq!(
            apply_compose_suggestion(
                draft,
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            )
            .map(|(next, _)| next),
            Some("আমি ভালো বন্ধু".to_string())
        );
        // Closing punctuation right after the span gets no
        // separator space, and the cursor stays before it.
        let draft = "tha, friend";
        let chips = compose_suggestions_at(draft, 3);
        let chip = chips
            .iter()
            .find(|chip| chip.insert == "thank you")
            .expect("phrase chip before punctuation");
        assert_eq!(
            apply_compose_suggestion(
                draft,
                &chip.insert,
                chip.replace_start,
                chip.replace_end,
                &chip.expected
            ),
            Some(("thank you, friend".to_string(), "thank you".len()))
        );
        // Cursor at the very start, or after finished
        // punctuation, suggests nothing; an out-of-range
        // cursor clamps to the draft end.
        assert!(compose_suggestions_at("thanks friend", 0).is_empty());
        assert!(compose_suggestions_at("thanks! friend", 7).is_empty());
        assert_eq!(
            compose_suggestions_at("tha", 999),
            compose_suggestions("tha")
        );
    }
}
