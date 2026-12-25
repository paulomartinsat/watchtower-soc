import type { Config } from './config.ts'
import type { Db } from './db.ts'
import type { Rule } from './detection/rule.ts'
import type { Pipeline } from './pipeline.ts'
import type { Blocks } from './response/blocks.ts'

export interface Services {
  db: Db
  config: Config
  rules: Rule[]
  pipeline: Pipeline
  blocks: Blocks
}
