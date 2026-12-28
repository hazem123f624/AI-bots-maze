<?php

declare(strict_types=1);

namespace Dsf;

/** Kinds of decoy resource. */
enum Kind: string
{
    case Credential = 'credential';
    case Environment = 'environment';
    case Database = 'database';
    case Cloud = 'cloud';
    case Archive = 'archive';
    case Configuration = 'configuration';
    case Notice = 'notice';
}
