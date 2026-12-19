## Clippy: 4 errors
- 2x error: using `clone` on type `RelayControl` which implements the `Copy` trait
- 1x error: redundant closure
- 1x error: doc quote line without `>` marker
### locations
- crates/aether-p2p/src/node.rs:811:25 error: redundant closure
- crates/aether-p2p/src/relay.rs:2365:44 error: using `clone` on type `RelayControl` which implements the `Copy` trait
- crates/aether-p2p/src/relay_router.rs:280:25 error: using `clone` on type `RelayControl` which implements the `Copy` trait
- crates/aether-p2p/src/transport.rs:49:5 error: doc quote line without `>` marker
## Test: 12 errors
- 2x error[E0308]: mismatched types
- 2x error[E0063]: missing field `bundle_name` in initializer of `chat_export::ChatExportAttachment`
- 2x error[E0509]: cannot move out of type `drafts::StoryDraft`, which implements the `Drop` trait
- 2x error: this arithmetic operation will overflow
- 2x error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- 1x error[E0382]: borrow of moved value: `group`
- 1x error[E0509]: cannot move out of type `aether_store::MessageRecord`, which implements the `Drop` trait
### locations
- crates/aether-push/src/endpoint.rs:427:20 error[E0308]: mismatched types
- crates/aether-push/src/sender.rs:776:22 error[E0308]: mismatched types
- crates/aether-messaging/src/chat_export.rs:754:34 error[E0063]: missing field `bundle_name` in initializer of `chat_export::ChatExportAttachment`
- crates/aether-messaging/src/chat_export.rs:789:34 error[E0063]: missing field `bundle_name` in initializer of `chat_export::ChatExportAttachment`
- crates/aether-messaging/src/drafts.rs:683:26 error[E0509]: cannot move out of type `drafts::StoryDraft`, which implements the `Drop` trait
- crates/aether-messaging/src/drafts.rs:683:26 error[E0509]: cannot move out of type `drafts::StoryDraft`, which implements the `Drop` trait
- crates/aether-messaging/src/group_leave.rs:251:47 error[E0382]: borrow of moved value: `group`
- crates/aether-messaging/src/group_leave.rs:286:42 error: this arithmetic operation will overflow
- crates/aether-messaging/src/key_rotation.rs:917:25 error: this arithmetic operation will overflow
- crates/aether-messaging/src/schedule.rs:444:41 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-messaging/src/schedule.rs:507:38 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-messaging/src/session.rs:2958:9 error[E0509]: cannot move out of type `aether_store::MessageRecord`, which implements the `Drop` trait
## Android: 267 errors
- 126x error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- 20x error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- 17x error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- 14x error[E0308]: mismatched types
- 8x error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- 7x error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- 7x error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- 6x error: usage of an `unsafe` block
- 5x error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- 3x error[E0599]: no method named `with_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- 3x error[E0505]: cannot move out of `state` because it is borrowed
- 3x error: unused variable: `weak`
- 3x error: unused variable: `state_clone`
- 2x error: unused import: `app_weak`
- 2x error[E0277]: `*mut ()` cannot be sent between threads safely
- 2x error[E0277]: `*mut ()` cannot be shared between threads safely
- 2x error: unused import: `image::GenericImageView`
- 2x error[E0509]: cannot move out of type `StoryDraft`, which implements the `Drop` trait
- 2x error[E0507]: cannot move out of dereference of `Zeroizing<Vec<u8>>`
- 2x error[E0382]: use of moved value: `weak`
- 2x error[E0382]: the type `Arc` does not implement `Copy`
- 1x error[E0425]: cannot find function `ingest_dht_frame` in module `stories_app`
- 1x error: unused imports: `FileTransfer` and `Reassembler`
- 1x error: unused import: `Mutex`
- 1x error: unsafe attribute used without unsafe
- 1x error: unused attribute
- 1x error[E0277]: `dyn std::io::Read` cannot be sent between threads safely
- 1x error[E0505]: cannot move out of `value` because it is borrowed
- 1x error[E0425]: cannot find function `request_runtime_permissions` in this scope
- 1x error[E0277]: the trait bound `Zeroizing<std::string::String>: serde::Serialize` is not satisfied
- 1x error[E0282]: type annotations needed
- 1x error[E0277]: can't compare `bool` with `{integer}`
- 1x error[E0614]: type `std::option::Option<StrokeMoveDrag>` cannot be dereferenced
- 1x error[E0599]: no method named `establish_session_with_prekey` found for struct `Arc<MessagingSession>` in the current scope
- 1x error[E0599]: no method named `set_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- 1x error[E0369]: binary operation `!=` cannot be applied to type `Result<&str, &std::io::Error>`
- 1x error: future cannot be sent between threads safely
- 1x error: unused import: `aether_media::SpeakerSink`
- 1x error: lifetime may not live long enough
- 1x error[E0499]: cannot borrow `*env` as mutable more than once at a time
- 1x error[E0382]: borrow of moved value: `invite.host_id`
- 1x error: value assigned to `members_after` is never read
- 1x error[E0382]: borrow of moved value: `invite`
- 1x error: unused variable: `had`
- 1x error[E0310]: the parameter type `impl ComponentHandle` may not live long enough
- 1x error[E0382]: borrow of moved value: `conversation.id`
- 1x error[E0382]: borrow of partially moved value: `conversation`
- 1x error[E0597]: `bytes` does not live long enough
- 1x error[E0509]: cannot move out of type `DraftRecord`, which implements the `Drop` trait
- 1x error: variable does not need to be mutable
### locations
- crates/aether-app/src/story_dht_app.rs:727:18 error[E0425]: cannot find function `ingest_dht_frame` in module `stories_app`
- crates/aether-app/src/lib.rs:57:42 error: unused imports: `FileTransfer` and `Reassembler`
- crates/aether-app/src/app_lock.rs:151:17 error: usage of an `unsafe` block
- crates/aether-app/src/contact_presence.rs:14:22 error: unused import: `Mutex`
- crates/aether-app/src/sos_app.rs:75:39 error: unused import: `app_weak`
- crates/aether-app/src/stories_app.rs:39:50 error: unused import: `app_weak`
- crates/aether-app/src/talkback_bridge_app.rs:1957:28 error: usage of an `unsafe` block
- crates/aether-app/src/talkback_bridge_app.rs:2033:28 error: usage of an `unsafe` block
- crates/aether-app/src/talkback_bridge_app.rs:2041:13 error: usage of an `unsafe` block
- crates/aether-app/src/lib.rs:842:13 error: usage of an `unsafe` block
- crates/aether-app/src/lib.rs:893:13 error: usage of an `unsafe` block
- crates/aether-app/src/libcxx_hash_memory.rs:330:3 error: unsafe attribute used without unsafe
- crates/aether-app/src/android.rs:1048:1 error: unused attribute
- crates/aether-app/src/whiteboard_app.rs:126:21 error[E0277]: `*mut ()` cannot be sent between threads safely
- crates/aether-app/src/whiteboard_app.rs:126:21 error[E0277]: `*mut ()` cannot be shared between threads safely
- crates/aether-app/src/lib.rs:8404:19 error[E0277]: `*mut ()` cannot be sent between threads safely
- crates/aether-app/src/lib.rs:8404:19 error[E0277]: `*mut ()` cannot be shared between threads safely
- crates/aether-app/src/push.rs:440:55 error[E0308]: mismatched types
- crates/aether-app/src/dht_mailbox_app.rs:577:5 error[E0277]: `dyn std::io::Read` cannot be sent between threads safely
- crates/aether-app/src/group_media_app.rs:660:24 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/rendezvous_app.rs:377:10 error[E0599]: no method named `with_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- crates/aether-app/src/rendezvous_app.rs:698:40 error[E0599]: no method named `with_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- crates/aether-app/src/story_dht_app.rs:462:48 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:17414:80 error[E0505]: cannot move out of `value` because it is borrowed
- crates/aether-app/src/android.rs:3825:19 error[E0425]: cannot find function `request_runtime_permissions` in this scope
- crates/aether-app/src/push.rs:695:9 error[E0308]: mismatched types
- crates/aether-app/src/app_lock_app.rs:242:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:368:41 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:392:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:444:24 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:453:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:467:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:535:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:568:28 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:636:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:647:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/app_lock_app.rs:657:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1228:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1261:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1273:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1284:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1295:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1316:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1358:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/calls_app.rs:1405:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/chat_export_app.rs:1134:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/chat_export_app.rs:1184:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/emoji_sheet_app.rs:349:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/emoji_sheet_app.rs:369:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/emoji_sheet_app.rs:378:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/emoji_sheet_app.rs:387:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/emoji_sheet_app.rs:400:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/ephemeral_room_app.rs:287:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/ephemeral_room_app.rs:324:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/ephemeral_room_app.rs:332:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/ephemeral_room_app.rs:353:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/group_call_app.rs:1093:36 error[E0308]: mismatched types
- crates/aether-app/src/group_call_app.rs:2831:24 error[E0308]: mismatched types
- crates/aether-app/src/media_gallery_app.rs:536:32 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_gallery_app.rs:669:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_gallery_app.rs:677:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_gallery_app.rs:684:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_gallery_app.rs:696:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_viewer_app.rs:164:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_viewer_app.rs:172:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/media_viewer_app.rs:195:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_journey_app.rs:694:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:162:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:190:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:212:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:222:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:267:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:302:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/message_select_app.rs:342:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:792:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:810:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:857:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:873:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:889:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:910:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:927:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:942:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:953:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:970:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:979:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/notification_profiles_app.rs:989:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:139:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:182:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:246:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:275:28 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:350:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:364:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/registration_lock_app.rs:389:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/rendezvous_app.rs:152:10 error[E0599]: no method named `with_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- crates/aether-app/src/rendezvous_app.rs:298:9 error[E0277]: the trait bound `Zeroizing<std::string::String>: serde::Serialize` is not satisfied
- crates/aether-app/src/rendezvous_app.rs:781:18 error[E0308]: mismatched types
- crates/aether-app/src/retry_chip_app.rs:278:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/retry_chip_app.rs:285:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/route_explain_app.rs:287:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:881:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:979:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:1020:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:1084:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:1110:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/sos_app.rs:1120:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/storage_usage_app.rs:866:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/storage_usage_app.rs:878:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/storage_usage_app.rs:891:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/storage_usage_app.rs:962:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:1297:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2106:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2114:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2122:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2136:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2157:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2173:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2186:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2195:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2204:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2213:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2242:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2248:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2256:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2272:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2288:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2297:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2307:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2315:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2323:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2331:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2343:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/stories_app.rs:2365:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/talkback_bridge_app.rs:762:24 error[E0282]: type annotations needed
- crates/aether-app/src/talkback_bridge_app.rs:2082:34 error[E0277]: can't compare `bool` with `{integer}`
- crates/aether-app/src/talkback_bridge_app.rs:2082:37 error[E0308]: mismatched types
- crates/aether-app/src/translate_app.rs:1855:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/translate_app.rs:1862:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/translate_app.rs:1892:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/translate_app.rs:1901:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/view_once_app.rs:301:20 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/voice_chapters_app.rs:352:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/voice_chapters_app.rs:358:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:255:35 error[E0614]: type `std::option::Option<StrokeMoveDrag>` cannot be dereferenced
- crates/aether-app/src/whiteboard_app.rs:2470:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2478:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2510:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2549:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2558:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2579:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2586:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2593:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2600:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2607:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2614:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2621:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2639:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2662:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2704:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2732:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2739:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/whiteboard_app.rs:2747:37 error[E0599]: no method named `as_weak` found for reference `&AppWindow` in the current scope
- crates/aether-app/src/lib.rs:1186:39 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:5242:10 error[E0599]: no method named `establish_session_with_prekey` found for struct `Arc<MessagingSession>` in the current scope
- crates/aether-app/src/lib.rs:6022:53 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:8047:76 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:14698:17 error[E0599]: no method named `set_prekey_store` found for struct `Arc<MessagingSession>` in the current scope
- crates/aether-app/src/lib.rs:18888:26 error[E0369]: binary operation `!=` cannot be applied to type `Result<&str, &std::io::Error>`
- crates/aether-app/src/lib.rs:28264:13 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:28349:9 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:28381:9 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:28413:9 error[E0308]: mismatched types
- crates/aether-app/src/lib.rs:31309:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31319:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31330:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31359:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31371:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31377:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31393:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31399:26 error[E0593]: function is expected to take 1 argument, but it takes 0 arguments
- crates/aether-app/src/lib.rs:31728:20 error: future cannot be sent between threads safely
- crates/aether-app/src/stories_app.rs:33:5 error: unused import: `image::GenericImageView`
- crates/aether-app/src/stories_app.rs:1309:17 error: unused import: `aether_media::SpeakerSink`
- crates/aether-app/src/whiteboard_app.rs:2390:21 error: unused import: `image::GenericImageView`
- crates/aether-app/src/android.rs:519:13 error: lifetime may not live long enough
- crates/aether-app/src/android.rs:3019:46 error[E0499]: cannot borrow `*env` as mutable more than once at a time
- crates/aether-app/src/channel_history_app.rs:101:22 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/channel_history_app.rs:102:25 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/channel_history_app.rs:103:23 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/channel_history_app.rs:104:22 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/channel_history_app.rs:108:20 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/chat_export_app.rs:312:28 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/chat_export_app.rs:372:29 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/chat_export_app.rs:385:31 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/chat_export_app.rs:386:30 error[E0509]: cannot move out of type `PollRecord`, which implements the `Drop` trait
- crates/aether-app/src/contact_presence.rs:524:24 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/dht_mailbox_app.rs:1260:29 error[E0505]: cannot move out of `state` because it is borrowed
- crates/aether-app/src/group_call_app.rs:2938:34 error[E0505]: cannot move out of `state` because it is borrowed
- crates/aether-app/src/group_call_app.rs:3810:57 error[E0382]: borrow of moved value: `invite.host_id`
- crates/aether-app/src/group_call_app.rs:4867:38 error[E0505]: cannot move out of `state` because it is borrowed
- crates/aether-app/src/key_rotation_app.rs:462:46 error: value assigned to `members_after` is never read
- crates/aether-app/src/linked_devices_app.rs:941:45 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/linked_devices_app.rs:1228:11 error[E0509]: cannot move out of type `LinkedDeviceFrame`, which implements the `Drop` trait
- crates/aether-app/src/roster_gossip_app.rs:644:34 error[E0382]: borrow of moved value: `invite`
- crates/aether-app/src/search_filters_app.rs:180:24 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/search_history_app.rs:417:13 error: unused variable: `had`
- crates/aether-app/src/storage_usage_app.rs:483:33 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/storage_usage_app.rs:602:33 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/stories_app.rs:370:25 error[E0509]: cannot move out of type `StoryDraft`, which implements the `Drop` trait
- crates/aether-app/src/stories_app.rs:398:25 error[E0509]: cannot move out of type `StoryDraft`, which implements the `Drop` trait
- crates/aether-app/src/stories_app.rs:614:24 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/story_dht_app.rs:492:24 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/talkback_bridge_app.rs:1816:9 error[E0310]: the parameter type `impl ComponentHandle` may not live long enough
- crates/aether-app/src/view_once_app.rs:218:18 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:1039:26 error[E0507]: cannot move out of dereference of `Zeroizing<Vec<u8>>`
- crates/aether-app/src/lib.rs:1286:26 error[E0507]: cannot move out of dereference of `Zeroizing<Vec<u8>>`
- crates/aether-app/src/lib.rs:6800:24 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:6897:42 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:6898:45 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:6969:25 error[E0382]: borrow of moved value: `conversation.id`
- crates/aether-app/src/lib.rs:8838:65 error[E0382]: borrow of partially moved value: `conversation`
- crates/aether-app/src/lib.rs:9292:42 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:9293:45 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:9370:43 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:10556:40 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:13371:70 error[E0597]: `bytes` does not live long enough
- crates/aether-app/src/lib.rs:14867:32 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:18552:32 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:19582:30 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:20754:24 error[E0509]: cannot move out of type `DraftRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:20934:46 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:20935:49 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:21206:28 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:22181:9 error: variable does not need to be mutable
- crates/aether-app/src/lib.rs:22423:22 error[E0382]: use of moved value: `weak`
- crates/aether-app/src/lib.rs:22423:22 error[E0382]: the type `Arc` does not implement `Copy`
- crates/aether-app/src/lib.rs:22387:9 error: unused variable: `weak`
- crates/aether-app/src/lib.rs:22388:9 error: unused variable: `state_clone`
- crates/aether-app/src/lib.rs:23169:54 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:23922:62 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:23923:66 error[E0509]: cannot move out of type `ScheduledMessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:27003:26 error[E0509]: cannot move out of type `MessageRecord`, which implements the `Drop` trait
- crates/aether-app/src/lib.rs:27323:21 error[E0382]: the type `Arc` does not implement `Copy`
- crates/aether-app/src/lib.rs:27323:21 error[E0382]: use of moved value: `weak`
- crates/aether-app/src/lib.rs:27274:9 error: unused variable: `weak`
- crates/aether-app/src/lib.rs:27275:9 error: unused variable: `state_clone`
- crates/aether-app/src/lib.rs:29345:9 error: unused variable: `weak`
- crates/aether-app/src/lib.rs:29346:9 error: unused variable: `state_clone`
- crates/aether-app/src/lib.rs:31141:37 error[E0509]: cannot move out of type `ContactRecord`, which implements the `Drop` trait
## Format: 0 errors
### locations
### tail
env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: -D warnings
  SLINT_COMPILER_DENY_WARNINGS: 1
  APP_ID: com.aethermesh.p2p.qzkxvm
  NDK_VERSION: 30.0.16248370
  BUILD_TOOLS: 37.0.0
  ANDROID_PLATFORM_PACKAGE: android-37.2
  CARGO_HOME: /home/runner/.cargo
  CARGO_INCREMENTAL: 0
##[endgroup]
info: syncing channel updates for 1.100.1-x86_64-unknown-linux-gnu
info: latest update on 2026-11-27 for version 1.100.1 (20ddd0171 2026-11-25)
info: component rustfmt is up to date
info: downloading 3 components
## Guard: 0 errors
### locations
### tail
shell: /usr/bin/bash -e {0}
env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: -D warnings
  SLINT_COMPILER_DENY_WARNINGS: 1
  APP_ID: com.aethermesh.p2p.qzkxvm
  NDK_VERSION: 30.0.16248370
  BUILD_TOOLS: 37.0.0
  ANDROID_PLATFORM_PACKAGE: android-37.2
##[endgroup]
DHT mailbox guard OK
strings: 900 local, 900 baseline, 0 action(s), 0 blocked — clean
version guard OK: 2.0.0 (code 100)
contrast guard OK (WCAG AA text 4.5 / non-text 3.0, light+dark, all surfaces)
Feature guard OK