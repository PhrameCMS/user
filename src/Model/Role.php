<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use JsonSerializable;
use PhrameCms\Core\Contract\DisplayableInterface;

final readonly class Role implements DisplayableInterface, JsonSerializable
{
    /**
     * @param list<string> $permissions
     */
    public function __construct(
        public string $id,
        public string $name,
        public string $label,
        public array $permissions = [],
    ) {}

    public function displayLabel(): string
    {
        $label = trim($this->label);
        if ($label !== '') {
            return $label;
        }

        $name = trim($this->name);
        if ($name !== '') {
            return $name;
        }

        return $this->id;
    }

    /**
     * @return array{
     *     id: string,
     *     name: string,
     *     label: string,
     *     permissions: list<string>,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'label' => $this->label,
            'permissions' => $this->permissions,
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     name: string,
     *     label: string,
     *     permissions: list<string>,
     * }
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
