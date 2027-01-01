import { z } from "zod";

export type Completion = {
  hasMore?: boolean;
  total?: number;
  values: string[];
};

/**
 * https://github.com/modelcontextprotocol/typescript-sdk/blob/3164da64d085ec4e022ae881329eee7b72f208d4/src/types.ts#L983-L1003
 */
export const CompletionZodSchema = z.object({
  /**
   * Indicates whether there are additional completion options beyond those provided in the current response, even if the exact total is unknown.
   */
  hasMore: z.optional(z.boolean()),
  /**
   * The total number of completion options available. This can exceed the number of values actually sent in the response.
   */
  total: z.optional(z.number().int()),
  /**
   * An array of completion values. The MCP spec caps this at 100 items; values
   * beyond the cap are trimmed by `capCompletionValues` (which sets `hasMore`)
   * rather than rejected, so the schema itself does not enforce the limit.
   */
  values: z.array(z.string()),
}) satisfies z.ZodType<Completion>;

/**
 * The MCP completion result must not exceed 100 values. Rather than failing when
 * a user-supplied completer returns more, trim to the cap and flag `hasMore` so
 * the client knows the list was truncated.
 */
const COMPLETION_VALUES_LIMIT = 100;

export const capCompletionValues = (completion: Completion): Completion => {
  if (completion.values.length <= COMPLETION_VALUES_LIMIT) {
    return completion;
  }

  return {
    ...completion,
    hasMore: true,
    values: completion.values.slice(0, COMPLETION_VALUES_LIMIT),
  };
};
