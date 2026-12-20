# Camera preview aspect / rotation (video call)

Root cause: phone camera sensors are mounted landscape and
Camera2 image-reader buffers arrive in sensor orientation.
Nothing in the call pipeline applied `SENSOR_ORIENTATION`, so
on a portrait phone the local preview (and the encoded video
the peer received) was sideways, and cover-cropping that
landscape frame into the portrait call stage / PiP threw away
most of the picture.

Fix:

- `VideoCapture::upright_rotation_degrees()` reports the
  clockwise rotation that makes frames upright in natural
  portrait orientation (Android reads `ACAMERA_SENSOR_ORIENTATION`;
  desktop/screen report 0).
- The media pipeline rotates each captured frame once, before
  both the local preview and the VP8 encoder, so self-view and
  peer see the same upright portrait picture. A 90/270°
  rotation swaps dimensions: 1920x1080 sensor size becomes a
  1080x1920 portrait frame.
- The adaptive-ladder bounding box is oriented to the frame
  aspect, so a portrait frame scales to 720x1280 instead of
  being shrunk into a 405x720 strip inside a landscape box.
- The 1:1 PiP is portrait 3:4 (96x128 narrow / 120x160 wide);
  group filmstrip thumbs are portrait 48x64. `image-fit: cover`
  now crops a portrait frame into a portrait box.

Honest limits: rotation targets the device's natural portrait
orientation; turning the phone landscape mid-call does not yet
re-rotate (no display-rotation feed into the pipeline). The
self-view is not mirrored (the same frame is encoded and sent;
mirroring only the preview is future work). Device proof owed:
front-camera video call in portrait — preview upright, peer
sees upright portrait video, no stretch.
