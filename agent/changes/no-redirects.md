### The provider client follows no redirect

A redirect from the model endpoint now fails the call. Followed, it would carry the API key and the prompt to wherever it pointed. An endpoint that answers with a redirect must be set to its final URL.
