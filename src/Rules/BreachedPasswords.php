<?php

namespace LangleyFoxall\LaravelNISTPasswordRules\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use JordJD\PasswordExposed\PasswordExposedChecker;

/**
 * Class BreachedPasswords.
 *
 * Implements the 'Passwords obtained from previous breach corpuses' recommendation
 * from NIST SP 800-63B section 5.1.1.2.
 */
class BreachedPasswords implements ValidationRule
{
    private PasswordExposedChecker $passwordExposedChecker;

    private string $message;

    /**
     * BreachedPasswords constructor.
     *
     * @param PasswordExposedChecker|null $passwordExposedChecker
     */
    public function __construct(PasswordExposedChecker $passwordExposedChecker = null)
    {
        $this->passwordExposedChecker = $passwordExposedChecker ?: new PasswordExposedChecker();
        $this->message = __('laravel-nist-password-rules::validation.found-in-data-breach');
    }

    /**
     * Run the validation rule.
     *
     * @param string  $attribute
     * @param mixed   $value
     * @param Closure $fail
     * @return void
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $password = (string) $value;

        if ($password === '') {
            return;
        }

        $exposed = false;

        if (method_exists($this->passwordExposedChecker, 'isExposed')) {
            $exposed = (bool) $this->passwordExposedChecker->isExposed($password);
        } elseif (method_exists($this->passwordExposedChecker, 'passwordExposed')) {
            $exposed = (bool) $this->passwordExposedChecker->passwordExposed($password);
        }

        if ($exposed) {
            $fail($this->message);
        }
    }
}