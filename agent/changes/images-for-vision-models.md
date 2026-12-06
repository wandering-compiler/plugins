### Images for vision models in Complete and CompleteStream

A user message can show the model pictures: `Message.images`. Each `Image` is
either `data` with its `media_type` (JPEG, PNG, WebP, GIF; at most 20 MiB) or
an https `url` that the model provider fetches. The plugin never fetches it.
`detail` asks for `LOW` (cheaper, enough to classify a picture) or `HIGH`.
A message holds at most 50 images.

The images' tokens are counted in `ModelUsage.input_tokens` like the text's,
so usage rows, scope limits and labels apply unchanged, and
`RESPONSE_FORMAT_JSON_OBJECT` works with them. `RunAgent` takes no images, and
neither does an assistant message: both are refused `INVALID_ARGUMENT`.
