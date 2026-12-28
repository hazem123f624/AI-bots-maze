<?php

declare(strict_types=1);

namespace Dsf;

/** What an application saw happening to a decoy. Report only what you observed. */
enum Action: string
{
    case Discovered = 'discovered';
    case MetadataAccessed = 'metadata_accessed';
    case Accessed = 'accessed';
    case Opened = 'opened';
    case Read = 'read';
    case Modified = 'modified';
    case Deleted = 'deleted';
}
