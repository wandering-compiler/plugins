### PDF documents for the model in Complete and CompleteStream

A user message can give the model PDF documents: `Message.documents`. A
`Document` is `data` (at most 20 MiB) with an optional `filename` the model is
shown (its path dropped; `document-<n>.pdf` when empty). A PDF with text, a
scanned PDF and a photographed page saved as a PDF all work: the model gets
the file, not extracted text. The plugin checks what the bytes are (a `%PDF-`
header in the first 1024 bytes), not what `media_type` says, and refuses a
`media_type` other than `application/pdf`. A message holds at most 50
documents, and the images and documents of one request together at most
50 MiB.

They travel to the provider after the message's images as `input_file` parts
of the Responses API. Their tokens are counted in `ModelUsage.input_tokens`,
so usage rows, scope limits and labels apply unchanged. `RunAgent` takes no
documents, and neither does an assistant message: both are refused
`INVALID_ARGUMENT`. The images of a request now count toward its 50 MiB too.
