// nginx escapes quotes as \x22, so a request full of them is logged as a line of about 100 KB.
export const MAX_LINE_LENGTH = 128 * 1024
