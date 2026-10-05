<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ChallengePresentation
{
    public function __construct(
        public string $id,
        public string $question,
        public string $answerField = '_secsuite_challenge_answer',
        public string $idField = '_secsuite_challenge_id',
    ) {
    }

    public function markup(): string
    {
        $question = htmlspecialchars($this->question, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $id = htmlspecialchars($this->id, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $answer = htmlspecialchars($this->answerField, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $idField = htmlspecialchars($this->idField, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<fieldset class="secsuite-login-challenge"><legend>Additional verification</legend>'
            .'<p>To continue, answer this security question: <b>'.$question.'</b></p>'
            .'<label for="secsuite-challenge-answer">Answer</label>'
            .'<input id="secsuite-challenge-answer" name="'.$answer.'" type="text" inputmode="numeric" autocomplete="off" required>'
            .'<input type="hidden" name="'.$idField.'" value="'.$id.'"></fieldset>';
    }
}
