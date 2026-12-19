// Removed 2026-12-19 by owner directive: Aether is an ONLINE
// P2P messenger. The story DHT mailbox (deposit story chunks
// on the DHT for audience members who are offline now, fetch
// when they next come online) is deleted from the build;
// this tombstone overwrites legacy copies on snapshot push,
// which cannot delete files. Stories fan out live to online
// audience members only.
